// Copyright 2026 open-security-platform Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	platformaudit "github.com/Schildkrote/platform/audit"
)

type persistedEvent struct {
	Time     string `json:"time"`
	Action   string `json:"action"`
	Rule     string `json:"rule,omitempty"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

func readPersisted(t *testing.T, path string) []persistedEvent {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("audit file is empty")
	}
	if data[len(data)-1] != '\n' {
		t.Fatalf("audit file is not newline-terminated: %q", data)
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'})
	events := make([]persistedEvent, 0, len(lines))
	for i, line := range lines {
		var ev persistedEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("decode line %d: %v", i+1, err)
		}
		events = append(events, ev)
	}
	return events
}

// writeValidAudit creates a valid audit file through the real gateway logger.
func writeValidAudit(t *testing.T, actions ...string) (path string, content []byte) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "audit.jsonl")
	logger, f, err := OpenFile(path)
	if err != nil {
		t.Fatalf("OpenFile(%q): %v", path, err)
	}
	for i, action := range actions {
		ev := Event{
			Time:   fmt.Sprintf("2026-01-01T00:00:%02dZ", i),
			Action: action,
			Rule:   "test-rule",
		}
		if err := logger.Log(ev); err != nil {
			_ = f.Close()
			t.Fatalf("Log(%q): %v", action, err)
		}
	}
	if !logger.Verify() {
		_ = f.Close()
		t.Fatal("logger.Verify() = false for freshly written chain")
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close audit file: %v", err)
	}
	content, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	return path, content
}

func TestMissingFileStartsAtGenesis(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.jsonl")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("precondition: %s should not exist (stat err=%v)", path, err)
	}

	logger, f, err := OpenFile(path)
	if err != nil {
		t.Fatalf("OpenFile(%q): %v", path, err)
	}
	if err := logger.Log(Event{Time: "2026-01-01T00:00:00Z", Action: "first"}); err != nil {
		_ = f.Close()
		t.Fatalf("Log: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	events := readPersisted(t, path)
	if len(events) != 1 {
		t.Fatalf("got %d records, want 1", len(events))
	}
	if events[0].PrevHash != "genesis" {
		t.Errorf("first prev_hash = %q, want %q", events[0].PrevHash, "genesis")
	}
	if events[0].Hash == "" || events[0].Hash == "genesis" {
		t.Errorf("first hash = %q, want a computed hash", events[0].Hash)
	}
	sum, err := platformaudit.VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if sum.Records != 1 || sum.Head != events[0].Hash {
		t.Errorf("VerifyFile = %+v, want records=1 head=%s", sum, events[0].Hash)
	}
}

func TestAppendCloseReopenAppendVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	first, f1, err := OpenFile(path)
	if err != nil {
		t.Fatalf("first OpenFile: %v", err)
	}
	for _, ev := range []Event{
		{Time: "2026-01-01T00:00:01Z", APIKey: "ak-1", Model: "gpt-4o", Action: "allow", Rule: "r1", Tokens: 4},
		{Time: "2026-01-01T00:00:02Z", APIKey: "ak-1", Model: "gpt-4o", Action: "redact", Rule: "r2", Redactions: []string{"EMAIL"}},
	} {
		if err := first.Log(ev); err != nil {
			_ = f1.Close()
			t.Fatalf("first Log: %v", err)
		}
	}
	if !first.Verify() {
		_ = f1.Close()
		t.Fatal("first logger Verify = false")
	}
	if err := f1.Close(); err != nil {
		t.Fatalf("close first file: %v", err)
	}

	session1, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read session1: %v", err)
	}
	firstEvents := readPersisted(t, path)
	if len(firstEvents) != 2 {
		t.Fatalf("session1 records = %d, want 2", len(firstEvents))
	}
	sum1, err := platformaudit.VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile after session1: %v", err)
	}
	if sum1.Records != 2 || sum1.Head != firstEvents[1].Hash {
		t.Fatalf("session1 summary = %+v, want records=2 head=%s", sum1, firstEvents[1].Hash)
	}
	if firstEvents[0].PrevHash != "genesis" {
		t.Errorf("first prev_hash = %q, want genesis", firstEvents[0].PrevHash)
	}
	if firstEvents[1].PrevHash != firstEvents[0].Hash {
		t.Errorf("second prev_hash = %q, want first hash %q", firstEvents[1].PrevHash, firstEvents[0].Hash)
	}

	// Reopening must verify and load the existing history without writing.
	second, f2, err := OpenFile(path)
	if err != nil {
		t.Fatalf("reopen OpenFile: %v", err)
	}
	defer f2.Close()
	if !second.Verify() {
		t.Fatal("reopened logger Verify = false over loaded history")
	}
	if got := second.chain.Len(); got != 2 {
		t.Errorf("reopened chain Len = %d, want 2", got)
	}
	if got := second.chain.Head(); got != sum1.Head {
		t.Errorf("reopened chain Head = %q, want %q", got, sum1.Head)
	}
	afterOpen, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after reopen: %v", err)
	}
	if !bytes.Equal(afterOpen, session1) {
		t.Fatal("reopening an existing audit file modified it")
	}

	if err := second.Log(Event{Time: "2026-01-01T00:00:03Z", APIKey: "ak-2", Action: "deny", Rule: "r3"}); err != nil {
		t.Fatalf("second Log: %v", err)
	}
	if !second.Verify() {
		t.Fatal("reopened logger Verify = false after appending")
	}
	if err := f2.Close(); err != nil {
		t.Fatalf("close second file: %v", err)
	}

	finalData, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read final: %v", err)
	}
	if !bytes.HasPrefix(finalData, session1) {
		t.Fatal("session1 records were modified on restart")
	}
	all := readPersisted(t, path)
	if len(all) != 3 {
		t.Fatalf("final records = %d, want 3", len(all))
	}
	if all[2].PrevHash != sum1.Head {
		t.Errorf("resumed record prev_hash = %q, want previous session head %q", all[2].PrevHash, sum1.Head)
	}
	if all[0].PrevHash != "genesis" || all[1].PrevHash != all[0].Hash || all[2].PrevHash != all[1].Hash {
		t.Error("final chain does not link genesis -> record1 -> record2 -> record3")
	}
	sumFinal, err := platformaudit.VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile final: %v", err)
	}
	if sumFinal.Records != 3 || sumFinal.Head != all[2].Hash {
		t.Errorf("final summary = %+v, want records=3 head=%s", sumFinal, all[2].Hash)
	}
}

func TestStartupRejectsCorruptAuditWithoutWriting(t *testing.T) {
	cases := []struct {
		name   string
		kind   error
		mutate func(lines []string, raw string) string
	}{
		{
			name: "malformed JSON",
			kind: platformaudit.ErrMalformed,
			mutate: func(lines []string, _ string) string {
				lines[1] = `{"time":"t","action":}`
				return strings.Join(lines, "\n") + "\n"
			},
		},
		{
			name: "tampered record content",
			kind: platformaudit.ErrHashMismatch,
			mutate: func(lines []string, _ string) string {
				lines[1] = strings.Replace(lines[1], `"action":"event-2"`, `"action":"tampered"`, 1)
				return strings.Join(lines, "\n") + "\n"
			},
		},
		{
			name: "tampered hash",
			kind: platformaudit.ErrHashMismatch,
			mutate: func(lines []string, _ string) string {
				i := strings.Index(lines[1], `"hash":"`) + len(`"hash":"`)
				flip := byte('0')
				if lines[1][i] == '0' {
					flip = '1'
				}
				lines[1] = lines[1][:i] + string(flip) + lines[1][i+1:]
				return strings.Join(lines, "\n") + "\n"
			},
		},
		{
			name: "truncated final line",
			kind: platformaudit.ErrFraming,
			mutate: func(lines []string, _ string) string {
				return strings.Join(lines[:3], "\n") + "\n" + lines[3][:len(lines[3])/2]
			},
		},
		{
			name: "missing final newline",
			kind: platformaudit.ErrFraming,
			mutate: func(lines []string, _ string) string {
				return strings.Join(lines, "\n")
			},
		},
		{
			name: "deleted middle record",
			kind: platformaudit.ErrBrokenLink,
			mutate: func(lines []string, _ string) string {
				return strings.Join(append(lines[:1:1], lines[2:]...), "\n") + "\n"
			},
		},
		{
			name: "reordered records",
			kind: platformaudit.ErrBrokenLink,
			mutate: func(lines []string, _ string) string {
				lines[1], lines[2] = lines[2], lines[1]
				return strings.Join(lines, "\n") + "\n"
			},
		},
		{
			name: "blank line",
			kind: platformaudit.ErrFraming,
			mutate: func(lines []string, _ string) string {
				return strings.Join(append(lines[:2:2], append([]string{""}, lines[2:]...)...), "\n") + "\n"
			},
		},
		{
			name: "missing hash member",
			kind: platformaudit.ErrMissingHash,
			mutate: func(lines []string, _ string) string {
				i := strings.Index(lines[2], `,"hash"`)
				lines[2] = lines[2][:i] + "}"
				return strings.Join(lines, "\n") + "\n"
			},
		},
		{
			name: "partial final line cut",
			kind: platformaudit.ErrFraming,
			mutate: func(_ []string, raw string) string {
				return raw[:len(raw)-8]
			},
		},
	}

	validPath, validContent := writeValidAudit(t, "event-1", "event-2", "event-3", "event-4")
	validLines := strings.Split(strings.TrimSuffix(string(validContent), "\n"), "\n")
	if len(validLines) != 4 {
		t.Fatalf("fixture has %d lines, want 4", len(validLines))
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := []byte(tc.mutate(append([]string(nil), validLines...), string(validContent)))
			if bytes.Equal(mutated, validContent) {
				t.Fatal("test mutation did not change the fixture")
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.jsonl")
			if err := os.WriteFile(path, mutated, 0o600); err != nil {
				t.Fatalf("write corrupt audit: %v", err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read before: %v", err)
			}

			logger, f, err := OpenFile(path)
			if err == nil {
				if f != nil {
					_ = f.Close()
				}
				t.Fatal("OpenFile accepted corrupt audit file")
			}
			if !errors.Is(err, platformaudit.ErrInvalidChain) {
				t.Errorf("error %v does not match ErrInvalidChain", err)
			}
			if !errors.Is(err, tc.kind) {
				t.Errorf("error %v does not match expected kind %v", err, tc.kind)
			}
			if logger != nil || f != nil {
				t.Errorf("failed OpenFile returned logger=%v file=%v, want nil/nil", logger, f)
				if f != nil {
					_ = f.Close()
				}
			}

			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read after: %v", err)
			}
			if !bytes.Equal(after, before) {
				t.Fatalf("corrupt audit file changed after rejected open:\nbefore=%q\nafter =%q", before, after)
			}
			st, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat after: %v", err)
			}
			if st.Size() != int64(len(before)) {
				t.Errorf("file size = %d, want %d (no writes)", st.Size(), len(before))
			}
			if _, err := platformaudit.VerifyFile(path); !errors.Is(err, platformaudit.ErrInvalidChain) {
				t.Errorf("file no longer invalid after rejected open: %v", err)
			}
		})
	}

	// Sanity check that the untouched fixture itself is still valid.
	if sum, err := platformaudit.VerifyFile(validPath); err != nil || sum.Records != 4 {
		t.Errorf("valid fixture VerifyFile = %+v, %v; want 4 valid records", sum, err)
	}
}
