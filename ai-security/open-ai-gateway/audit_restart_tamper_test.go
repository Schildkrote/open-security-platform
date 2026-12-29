// Copyright 2026 open-security-platform Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Schildkrote/open-ai-gateway/internal/audit"
	"github.com/Schildkrote/open-ai-gateway/internal/mockupstream"
	"github.com/Schildkrote/open-ai-gateway/internal/policy"
	"github.com/Schildkrote/open-ai-gateway/internal/proxy"
	"github.com/Schildkrote/open-ai-gateway/internal/ratelimit"
	platformaudit "github.com/Schildkrote/platform/audit"
)

// These tests exercise the audit trail through real gateway requests rather
// than by calling the logger's helpers directly. They pin two guarantees the
// gateway makes at startup and restart:
//
//  1. Restarting over a valid trail verifies its history, writes nothing on
//     open, and links new events to the previous head.
//  2. Tampering with the trail (content, hashes, chain links, framing,
//     deletion, reordering) is detected, the rejected reopen fails closed
//     without appending a single byte, and main() refuses to start at all when
//     the configured audit file is corrupt.
//
// The shared/audit package intentionally does not promise to detect a party
// who rewrites or truncates whole records off the tail into a fresh, internally
// consistent shorter chain; that limitation is documented on the platform
// package and is not asserted as detected here.

const (
	auditStartupTriggerEnv    = "OSP_TEST_RUN_CORRUPT_AUDIT_STARTUP"
	auditStartupConfigPathEnv = "OSP_TEST_CORRUPT_AUDIT_CONFIG"
)

// auditTamperCase describes one corruption of a valid audit file derived from
// real gateway traffic.
type auditTamperCase struct {
	name     string
	kind     error
	kindText string
	mutate   func(lines []string, raw []byte) []byte
}

func auditJoinLines(lines []string) []byte {
	return []byte(strings.Join(lines, "\n") + "\n")
}

func auditSplitLines(content []byte) []string {
	return strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
}

// flipHexAt flips one hex digit in s at the byte offset i so the result remains
// a syntactically valid 64-char lowercase hex string but no longer matches the
// original value.
func auditFlipHexAt(t *testing.T, s string, i int) string {
	t.Helper()
	if i < 0 || i >= len(s) {
		t.Fatalf("flip offset %d out of range for %q", i, s)
	}
	flip := byte('0')
	if s[i] == '0' {
		flip = '1'
	}
	return s[:i] + string(flip) + s[i+1:]
}

// auditTamperCases returns the corruptions applied by both the reopen-refusal
// test and the main-level startup-refusal test. Each mutation changes the
// valid fixture into a trail that must fail verification with the stated kind.
func auditTamperCases(t *testing.T) []auditTamperCase {
	t.Helper()
	return []auditTamperCase{
		{
			name:     "tampered record body",
			kind:     platformaudit.ErrHashMismatch,
			kindText: "hash mismatch",
			mutate: func(lines []string, _ []byte) []byte {
				lines[0] = strings.Replace(lines[0], `"action":"allow"`, `"action":"tampered"`, 1)
				return auditJoinLines(lines)
			},
		},
		{
			name:     "tampered hash",
			kind:     platformaudit.ErrHashMismatch,
			kindText: "hash mismatch",
			mutate: func(lines []string, _ []byte) []byte {
				const marker = `"hash":"`
				i := strings.Index(lines[1], marker)
				if i < 0 {
					return auditJoinLines(lines)
				}
				i += len(marker)
				lines[1] = auditFlipHexAt(t, lines[1], i)
				return auditJoinLines(lines)
			},
		},
		{
			name:     "tampered prev_hash",
			kind:     platformaudit.ErrBrokenLink,
			kindText: "broken prev_hash link",
			mutate: func(lines []string, _ []byte) []byte {
				const marker = `"prev_hash":"`
				i := strings.Index(lines[1], marker)
				if i < 0 {
					return auditJoinLines(lines)
				}
				i += len(marker)
				lines[1] = auditFlipHexAt(t, lines[1], i)
				return auditJoinLines(lines)
			},
		},
		{
			name:     "malformed JSON",
			kind:     platformaudit.ErrMalformed,
			kindText: "malformed record",
			mutate: func(lines []string, _ []byte) []byte {
				lines[1] = `{"time":"t","action":}`
				return auditJoinLines(lines)
			},
		},
		{
			name:     "partial final record",
			kind:     platformaudit.ErrFraming,
			kindText: "bad line framing",
			mutate: func(lines []string, _ []byte) []byte {
				return []byte(strings.Join(lines[:3], "\n") + "\n" + lines[3][:len(lines[3])/2])
			},
		},
		{
			name:     "missing final newline",
			kind:     platformaudit.ErrFraming,
			kindText: "bad line framing",
			mutate: func(_ []string, raw []byte) []byte {
				return bytes.TrimSuffix(raw, []byte{'\n'})
			},
		},
		{
			name:     "deleted middle record",
			kind:     platformaudit.ErrBrokenLink,
			kindText: "broken prev_hash link",
			mutate: func(lines []string, _ []byte) []byte {
				return auditJoinLines(append(lines[:1:1], lines[2:]...))
			},
		},
		{
			name:     "reordered records",
			kind:     platformaudit.ErrBrokenLink,
			kindText: "broken prev_hash link",
			mutate: func(lines []string, _ []byte) []byte {
				lines[1], lines[2] = lines[2], lines[1]
				return auditJoinLines(lines)
			},
		},
		{
			name:     "blank line",
			kind:     platformaudit.ErrFraming,
			kindText: "bad line framing",
			mutate: func(lines []string, _ []byte) []byte {
				withBlank := make([]string, 0, len(lines)+1)
				withBlank = append(withBlank, lines[:2]...)
				withBlank = append(withBlank, "")
				withBlank = append(withBlank, lines[2:]...)
				return auditJoinLines(withBlank)
			},
		},
		{
			name:     "missing hash member",
			kind:     platformaudit.ErrMissingHash,
			kindText: "missing or invalid hash",
			mutate: func(lines []string, _ []byte) []byte {
				i := strings.Index(lines[2], `,"hash"`)
				if i < 0 {
					return auditJoinLines(lines)
				}
				lines[2] = lines[2][:i] + "}"
				return auditJoinLines(lines)
			},
		},
	}
}

func newAuditTestGateway(t *testing.T, logger *audit.Logger, requestsPerMinute int) *proxy.Gateway {
	t.Helper()
	up := httptest.NewServer(mockupstream.Handler())
	t.Cleanup(up.Close)

	engine := &policy.Engine{
		Default: policy.Allow,
		Rules: []policy.Rule{{
			Name:         "no-legacy",
			ModelPattern: "^gpt-3",
			Action:       policy.Deny,
			Reason:       "deprecated",
		}},
	}
	if err := engine.Compile(); err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	return &proxy.Gateway{
		UpstreamURL:    up.URL,
		Engine:         engine,
		Limiter:        ratelimit.New(ratelimit.Limits{RequestsPerMinute: requestsPerMinute}),
		Audit:          logger,
		RedactRequest:  true,
		RedactResponse: true,
	}
}

func auditChatRequest(t *testing.T, model, content string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"model":    model,
		"messages": []map[string]string{{"role": "user", "content": content}},
	})
	if err != nil {
		t.Fatalf("marshal chat request: %v", err)
	}
	return string(body)
}

func auditGatewayPost(gw http.Handler, apiKey, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", apiKey)
	rr := httptest.NewRecorder()
	gw.ServeHTTP(rr, req)
	return rr
}

// auditSessionOneRequests emits the first session's real gateway traffic:
// an allow with PII redaction, a policy deny, a malformed body and a rate
// limited request. The caller must configure the gateway with
// RequestsPerMinute=1 so the final allowed-model request is rate limited.
func auditSessionOneRequests(t *testing.T, gw http.Handler) {
	t.Helper()
	cases := []struct {
		name       string
		apiKey     string
		body       string
		wantStatus int
	}{
		{
			name:       "allow with PII redaction",
			apiKey:     "sk-session-one",
			body:       auditChatRequest(t, "gpt-4o", "my email is jane.doe@example.com"),
			wantStatus: http.StatusOK,
		},
		{
			name:       "policy deny",
			apiKey:     "sk-session-one",
			body:       auditChatRequest(t, "gpt-3.5-turbo", "hello"),
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "malformed request",
			apiKey:     "sk-session-one",
			body:       `{"model":`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "rate limited",
			apiKey:     "sk-session-one",
			body:       auditChatRequest(t, "gpt-4o", "second allowed request"),
			wantStatus: http.StatusTooManyRequests,
		},
	}
	for _, tc := range cases {
		rr := auditGatewayPost(gw, tc.apiKey, tc.body)
		if rr.Code != tc.wantStatus {
			t.Fatalf("%s: status = %d, want %d; body=%s", tc.name, rr.Code, tc.wantStatus, rr.Body.String())
		}
	}
}

// auditSessionTwoRequests emits the post-restart real gateway traffic against
// a fresh gateway sharing the reopened audit logger.
func auditSessionTwoRequests(t *testing.T, gw http.Handler) {
	t.Helper()
	rr := auditGatewayPost(gw, "sk-session-two", auditChatRequest(t, "gpt-4o", "restarted gateway request"))
	if rr.Code != http.StatusOK {
		t.Fatalf("post-restart allow: status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	rr = auditGatewayPost(gw, "sk-session-two", auditChatRequest(t, "gpt-3.5-turbo", "still denied"))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("post-restart deny: status = %d, want 403; body=%s", rr.Code, rr.Body.String())
	}
}

// auditEventsFromBytes parses a persisted JSONL trail into gateway events.
func auditEventsFromBytes(t *testing.T, data []byte) []audit.Event {
	t.Helper()
	if len(data) == 0 {
		t.Fatal("audit file is empty")
	}
	if data[len(data)-1] != '\n' {
		t.Fatalf("audit file is not newline-terminated: %q", data)
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'})
	events := make([]audit.Event, 0, len(lines))
	for i, line := range lines {
		var ev audit.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("decode audit line %d: %v (line=%q)", i+1, err, line)
		}
		events = append(events, ev)
	}
	return events
}

// assertAuditChainLinks verifies the persisted records link genesis -> ... and
// reports the final head hash.
func assertAuditChainLinks(t *testing.T, events []audit.Event) string {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("no persisted audit events")
	}
	prev := "genesis"
	for i, ev := range events {
		if ev.PrevHash != prev {
			t.Errorf("event %d prev_hash = %q, want %q", i, ev.PrevHash, prev)
		}
		if ev.Hash == "" || ev.Hash == "genesis" {
			t.Errorf("event %d hash = %q, want a computed hash", i, ev.Hash)
		}
		prev = ev.Hash
	}
	return prev
}

// writeGatewayAuditFixture produces a valid four-record audit file using the
// real gateway, proxy and audit.OpenFile path.
func writeGatewayAuditFixture(t *testing.T) (path string, content []byte) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "audit.jsonl")
	logger, f, err := audit.OpenFile(path)
	if err != nil {
		t.Fatalf("OpenFile(%q): %v", path, err)
	}
	gw := newAuditTestGateway(t, logger, 1)
	auditSessionOneRequests(t, gw)
	if !logger.Verify() {
		_ = f.Close()
		t.Fatal("logger.Verify() = false after gateway requests")
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close audit file: %v", err)
	}
	content, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	events := auditEventsFromBytes(t, content)
	if len(events) != 4 {
		t.Fatalf("fixture has %d audit records, want 4", len(events))
	}
	assertAuditChainLinks(t, events)
	sum, err := platformaudit.VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile on valid fixture: %v", err)
	}
	if sum.Records != 4 || sum.Head != events[3].Hash {
		t.Fatalf("fixture VerifyFile summary = %+v, want records=4 head=%s", sum, events[3].Hash)
	}
	return path, content
}

func TestGatewayAuditRestartResumeFullChain(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	// Session 1: real gateway requests emit a varied audit trail.
	logger1, f1, err := audit.OpenFile(auditPath)
	if err != nil {
		t.Fatalf("OpenFile session1: %v", err)
	}
	gw1 := newAuditTestGateway(t, logger1, 1)
	auditSessionOneRequests(t, gw1)
	if !logger1.Verify() {
		_ = f1.Close()
		t.Fatal("session1 logger.Verify() = false")
	}
	if err := f1.Close(); err != nil {
		t.Fatalf("close session1 audit file: %v", err)
	}

	session1Bytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read session1 audit file: %v", err)
	}
	session1Events := auditEventsFromBytes(t, session1Bytes)
	if len(session1Events) != 4 {
		t.Fatalf("session1 records = %d, want 4", len(session1Events))
	}
	assertAuditChainLinks(t, session1Events)

	wantSession1 := []struct {
		action string
		rule   string
		model  string
	}{
		{action: "allow", model: "gpt-4o"},
		{action: "deny", rule: "no-legacy", model: "gpt-3.5-turbo"},
		{action: "denied", rule: "malformed-request"},
		{action: "rate_limited", model: "gpt-4o"},
	}
	for i, want := range wantSession1 {
		ev := session1Events[i]
		if ev.Action != want.action {
			t.Errorf("session1 event %d action = %q, want %q", i, ev.Action, want.action)
		}
		if ev.Rule != want.rule {
			t.Errorf("session1 event %d rule = %q, want %q", i, ev.Rule, want.rule)
		}
		if want.model != "" && ev.Model != want.model {
			t.Errorf("session1 event %d model = %q, want %q", i, ev.Model, want.model)
		}
	}
	if !strings.Contains(strings.Join(session1Events[0].Redactions, ","), "EMAIL") {
		t.Errorf("session1 allow event redactions = %v, want an EMAIL redaction kind", session1Events[0].Redactions)
	}
	if session1Events[0].PrevHash != "genesis" {
		t.Errorf("session1 first event prev_hash = %q, want genesis", session1Events[0].PrevHash)
	}
	if session1Events[1].PrevHash != session1Events[0].Hash ||
		session1Events[2].PrevHash != session1Events[1].Hash ||
		session1Events[3].PrevHash != session1Events[2].Hash {
		t.Error("session1 records do not link head-to-tail")
	}

	sum1, err := platformaudit.VerifyFile(auditPath)
	if err != nil {
		t.Fatalf("VerifyFile session1: %v", err)
	}
	if sum1.Records != 4 || sum1.Head != session1Events[3].Hash {
		t.Fatalf("session1 VerifyFile = %+v, want records=4 head=%s", sum1, session1Events[3].Hash)
	}

	// Restart: reopening must verify the loaded history and must not modify the
	// file before any new event is logged.
	logger2, f2, err := audit.OpenFile(auditPath)
	if err != nil {
		t.Fatalf("OpenFile session2: %v", err)
	}
	afterReopen, err := os.ReadFile(auditPath)
	if err != nil {
		_ = f2.Close()
		t.Fatalf("read after reopen: %v", err)
	}
	if !bytes.Equal(afterReopen, session1Bytes) {
		_ = f2.Close()
		t.Fatal("reopening a valid audit file modified its bytes")
	}
	if !logger2.Verify() {
		_ = f2.Close()
		t.Fatal("reopened logger.Verify() = false over loaded history")
	}

	// Session 2: a fresh gateway process continues the trail through the
	// reopened logger.
	gw2 := newAuditTestGateway(t, logger2, 10)
	auditSessionTwoRequests(t, gw2)
	if !logger2.Verify() {
		_ = f2.Close()
		t.Fatal("session2 logger.Verify() = false after new requests")
	}
	if err := f2.Close(); err != nil {
		t.Fatalf("close session2 audit file: %v", err)
	}

	finalBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read final audit file: %v", err)
	}
	if !bytes.HasPrefix(finalBytes, session1Bytes) {
		t.Fatal("session1 records were modified across restart")
	}
	allEvents := auditEventsFromBytes(t, finalBytes)
	if len(allEvents) != 6 {
		t.Fatalf("final records = %d, want 6", len(allEvents))
	}
	assertAuditChainLinks(t, allEvents)
	if got := allEvents[0].PrevHash; got != "genesis" {
		t.Errorf("first prev_hash = %q, want genesis", got)
	}
	if got := allEvents[4].PrevHash; got != sum1.Head {
		t.Errorf("first post-restart prev_hash = %q, want previous session head %q", got, sum1.Head)
	}
	if allEvents[4].Action != "allow" || allEvents[5].Action != "deny" {
		t.Errorf("session2 actions = [%q, %q], want [allow, deny]", allEvents[4].Action, allEvents[5].Action)
	}

	sumFinal, err := platformaudit.VerifyFile(auditPath)
	if err != nil {
		t.Fatalf("VerifyFile final: %v", err)
	}
	if sumFinal.Records != 6 || sumFinal.Head != allEvents[5].Hash {
		t.Errorf("final VerifyFile = %+v, want records=6 head=%s", sumFinal, allEvents[5].Hash)
	}
}

func TestGatewayAuditDetectsTamperingAndRefusesReopen(t *testing.T) {
	validPath, validContent := writeGatewayAuditFixture(t)
	validLines := auditSplitLines(validContent)
	if len(validLines) != 4 {
		t.Fatalf("fixture has %d lines, want 4", len(validLines))
	}

	for _, tc := range auditTamperCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(append([]string(nil), validLines...), validContent)
			if bytes.Equal(mutated, validContent) {
				t.Fatal("test mutation did not change the valid fixture")
			}
			path := filepath.Join(t.TempDir(), "corrupt-audit.jsonl")
			if err := os.WriteFile(path, mutated, 0o600); err != nil {
				t.Fatalf("write corrupt audit file: %v", err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read corrupt file before open: %v", err)
			}

			logger, f, err := audit.OpenFile(path)
			if err == nil {
				if f != nil {
					_ = f.Close()
				}
				t.Fatal("OpenFile accepted a tampered audit file")
			}
			if logger != nil || f != nil {
				if f != nil {
					_ = f.Close()
				}
				t.Errorf("rejected OpenFile returned logger=%v file=%v, want nil/nil", logger, f)
			}
			if !errors.Is(err, platformaudit.ErrInvalidChain) {
				t.Errorf("OpenFile error %v does not match ErrInvalidChain", err)
			}
			if !errors.Is(err, tc.kind) {
				t.Errorf("OpenFile error %v does not match expected kind %v", err, tc.kind)
			}
			if !strings.Contains(err.Error(), tc.kindText) {
				t.Errorf("OpenFile error %q does not mention %q", err.Error(), tc.kindText)
			}

			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read corrupt file after rejected open: %v", err)
			}
			if !bytes.Equal(after, before) {
				t.Fatalf("rejected reopen changed audit bytes:\nbefore=%q\nafter =%q", before, after)
			}
			st, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat corrupt audit file: %v", err)
			}
			if st.Size() != int64(len(before)) {
				t.Fatalf("audit file size after rejected open = %d, want %d (no bytes appended)", st.Size(), len(before))
			}

			// A second open must still be refused, still append nothing, and the
			// file must remain unacceptable to an independent verifier.
			logger2, f2, err2 := audit.OpenFile(path)
			if err2 == nil {
				if f2 != nil {
					_ = f2.Close()
				}
				t.Fatal("subsequent OpenFile accepted a rejected/corrupt audit file")
			}
			if logger2 != nil || f2 != nil {
				if f2 != nil {
					_ = f2.Close()
				}
				t.Errorf("second rejected OpenFile returned logger=%v file=%v, want nil/nil", logger2, f2)
			}
			if !errors.Is(err2, platformaudit.ErrInvalidChain) {
				t.Errorf("second OpenFile error %v does not match ErrInvalidChain", err2)
			}
			afterAgain, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read corrupt file after second rejected open: %v", err)
			}
			if !bytes.Equal(afterAgain, before) {
				t.Fatalf("subsequent rejected open appended/changed bytes:\nbefore=%q\nafter =%q", before, afterAgain)
			}
			stAgain, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat corrupt audit file after second open: %v", err)
			}
			if stAgain.Size() != int64(len(before)) {
				t.Fatalf("audit file size after second rejected open = %d, want %d", stAgain.Size(), len(before))
			}
			if _, verifyErr := platformaudit.VerifyFile(path); !errors.Is(verifyErr, platformaudit.ErrInvalidChain) {
				t.Errorf("VerifyFile after rejected opens = %v, want ErrInvalidChain", verifyErr)
			}
		})
	}

	// The untouched fixture itself must still be valid.
	if sum, err := platformaudit.VerifyFile(validPath); err != nil || sum.Records != 4 {
		t.Errorf("valid fixture VerifyFile = %+v, %v; want 4 valid records", sum, err)
	}
}

func TestGatewayStartupRefusesCorruptAuditFile(t *testing.T) {
	if os.Getenv(auditStartupTriggerEnv) == "1" {
		cfgPath := os.Getenv(auditStartupConfigPathEnv)
		// Reset os.Args so main()'s flag.Parse reads the configured config path;
		// the outer test binary has already parsed the go test flags.
		os.Args = []string{os.Args[0], "-config", cfgPath}
		main()
		return
	}

	_, validContent := writeGatewayAuditFixture(t)
	validLines := auditSplitLines(validContent)
	if len(validLines) != 4 {
		t.Fatalf("fixture has %d lines, want 4", len(validLines))
	}

	allCases := auditTamperCases(t)
	startupCases := make([]auditTamperCase, 0, 3)
	for _, tc := range allCases {
		switch tc.name {
		case "tampered record body", "malformed JSON", "deleted middle record":
			startupCases = append(startupCases, tc)
		}
	}
	if len(startupCases) != 3 {
		t.Fatalf("selected %d startup tamper cases, want 3", len(startupCases))
	}

	for _, tc := range startupCases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(append([]string(nil), validLines...), validContent)
			if bytes.Equal(mutated, validContent) {
				t.Fatal("test mutation did not change the valid fixture")
			}
			dir := t.TempDir()
			auditPath := filepath.Join(dir, "corrupt-audit.jsonl")
			if err := os.WriteFile(auditPath, mutated, 0o600); err != nil {
				t.Fatalf("write corrupt audit file: %v", err)
			}
			cfgBytes, err := json.Marshal(map[string]any{
				"audit_file": auditPath,
				"listen":     "127.0.0.1:0",
			})
			if err != nil {
				t.Fatalf("marshal config: %v", err)
			}
			cfgPath := filepath.Join(dir, "config.json")
			if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			before, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatalf("read corrupt audit before startup: %v", err)
			}
			beforeStat, err := os.Stat(auditPath)
			if err != nil {
				t.Fatalf("stat corrupt audit before startup: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGatewayStartupRefusesCorruptAuditFile$")
			cmd.Env = auditStartupEnv(cfgPath)
			out, err := cmd.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("startup subprocess timed out: %v\n%s", ctx.Err(), out)
			}
			if err == nil {
				t.Fatalf("startup unexpectedly succeeded on corrupt audit file; output:\n%s", out)
			}
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) && exitErr.ExitCode() == 0 {
				t.Fatalf("startup exit code = 0, want nonzero; output:\n%s", out)
			}
			output := string(out)
			if !strings.Contains(output, "open audit file") {
				t.Errorf("startup failure did not come from audit open; output:\n%s", output)
			}
			if !strings.Contains(output, tc.kindText) {
				t.Errorf("startup failure output missing audit error %q; output:\n%s", tc.kindText, output)
			}
			if strings.Contains(output, "listening on") {
				t.Errorf("startup reached listener despite corrupt audit file; output:\n%s", output)
			}

			after, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatalf("read corrupt audit after startup: %v", err)
			}
			if !bytes.Equal(after, before) {
				t.Fatalf("startup refusal modified the corrupt audit file:\nbefore=%q\nafter =%q", before, after)
			}
			afterStat, err := os.Stat(auditPath)
			if err != nil {
				t.Fatalf("stat corrupt audit after startup: %v", err)
			}
			if afterStat.Size() != beforeStat.Size() || afterStat.Size() != int64(len(before)) {
				t.Fatalf("audit file size after startup refusal = %d, want %d (no bytes appended)",
					afterStat.Size(), beforeStat.Size())
			}
			if _, verifyErr := platformaudit.VerifyFile(auditPath); !errors.Is(verifyErr, platformaudit.ErrInvalidChain) {
				t.Errorf("corrupt audit file after startup refusal VerifyFile = %v, want ErrInvalidChain", verifyErr)
			}
		})
	}
}

// auditStartupEnv builds the subprocess environment, stripping inherited auth
// overrides and any inherited trigger/config keys before adding ours.
func auditStartupEnv(cfgPath string) []string {
	blocked := map[string]bool{
		auditStartupTriggerEnv:    true,
		auditStartupConfigPathEnv: true,
	}
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range startupTestEnv() {
		key, _, _ := strings.Cut(kv, "=")
		if blocked[key] {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		auditStartupTriggerEnv+"=1",
		auditStartupConfigPathEnv+"="+cfgPath,
	)
	return env
}
