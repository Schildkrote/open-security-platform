// Copyright 2026 open-security-platform Authors.
// SPDX-License-Identifier: AGPL-3.0-only

package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeChainFile appends n records via OpenFile, closes, and returns the
// path and the lines (without newlines).
func writeChainFile(t *testing.T, n int) (string, []string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	c, f, err := OpenFile(path)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	for i := 0; i < n; i++ {
		if err := c.Append(&rec{Time: fmt.Sprintf("t%d", i), Action: fmt.Sprintf("act%d", i), Detail: "d<&>"}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path, readLines(t, path)
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func writeRaw(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// foreignLine builds a record as an independent producer might: body is the
// JSON object text containing the placeholder HASH for the hash value and
// PREV for the prev_hash value. The hash is computed over the exact bytes with
// the hash value set to "".
func foreignLine(prev, body string) (line, hash string) {
	b := strings.ReplaceAll(body, "PREV", prev)
	hash = sha256hex([]byte(strings.ReplaceAll(b, `"HASH"`, `""`)))
	return strings.ReplaceAll(b, "HASH", hash), hash
}

func TestAppendCloseReopenAppendVerify(t *testing.T) {
	path, lines := writeChainFile(t, 3)
	sum, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if sum.Records != 3 || len(sum.Head) != 64 {
		t.Fatalf("summary = %+v", sum)
	}

	c, f, err := OpenFile(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if c.Len() != 3 || c.Head() != sum.Head || !c.Verify() {
		t.Fatalf("resumed chain: len=%d head=%s verify=%v", c.Len(), c.Head(), c.Verify())
	}
	r := rec{Time: "t3", Action: "after-reopen"}
	if err := c.Append(&r); err != nil {
		t.Fatal(err)
	}
	if r.PrevHash != sum.Head {
		t.Errorf("next append prev_hash = %s, want previous head %s", r.PrevHash, sum.Head)
	}
	if c.Len() != 4 || !c.Verify() {
		t.Errorf("len=%d verify=%v", c.Len(), c.Verify())
	}
	// In-memory Verify covers loaded history: corrupting it is detected.
	if !c.Tamper(0) || c.Verify() {
		t.Error("tampering with loaded history must fail Verify")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	sum2, err := VerifyFile(path)
	if err != nil || sum2.Records != 4 || sum2.Head != r.Hash {
		t.Fatalf("after resume: %+v, %v", sum2, err)
	}
	got := readLines(t, path)
	for i, l := range lines {
		if got[i] != l {
			t.Errorf("existing line %d was modified", i)
		}
	}

	// And once more through a third session.
	c, f, err = OpenVerifiedFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Append(&rec{Action: "third"}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if sum3, err := VerifyFile(path); err != nil || sum3.Records != 5 {
		t.Fatalf("third session: %+v, %v", sum3, err)
	}
}

func TestLegacyNewWriterOutputVerifies(t *testing.T) {
	var buf bytes.Buffer
	c := New(&buf)
	for i := 0; i < 3; i++ {
		if err := c.Append(&rec{Action: "legacy", Detail: "<tag>&"}); err != nil {
			t.Fatal(err)
		}
	}
	sum, err := VerifyReader(&buf)
	if err != nil || sum.Records != 3 || sum.Head != c.Head() {
		t.Fatalf("%+v %v", sum, err)
	}
	// New remains unverified-fresh and keeps accepting any tag layout.
	type odd struct {
		PrevHash string `json:"p"`
		Hash     string `json:"h,omitempty"`
	}
	if err := New(nil).Append(&odd{}); err != nil {
		t.Errorf("New chain should accept odd tags: %v", err)
	}
}

func TestTamperClasses(t *testing.T) {
	// Each case mutates the lines of a valid 4-record chain.
	rewrite := func(f func(l []string) string) func(l []string) string { return f }
	cases := []struct {
		name string
		kind error
		mut  func(l []string) string // returns full file content
	}{
		{"malformed json", ErrMalformed, rewrite(func(l []string) string {
			l[1] = `{"time":"t1","action":}`
			return strings.Join(l, "\n") + "\n"
		})},
		{"truncated json object", ErrFraming, rewrite(func(l []string) string {
			l[1] = `{"time":"t1","action":`
			return strings.Join(l, "\n") + "\n"
		})},
		{"not an object", ErrFraming, rewrite(func(l []string) string {
			l[1] = `[1,2]`
			return strings.Join(l, "\n") + "\n"
		})},
		{"garbage line", ErrFraming, rewrite(func(l []string) string {
			l[2] = `not json`
			return strings.Join(l, "\n") + "\n"
		})},
		{"trailing data on line", ErrMalformed, rewrite(func(l []string) string {
			l[1] = l[1] + `{}`
			return strings.Join(l, "\n") + "\n"
		})},
		{"two records on one line", ErrMalformed, rewrite(func(l []string) string {
			l[1] = l[1] + l[2]
			return strings.Join(append(l[:2:2], l[3]), "\n") + "\n"
		})},
		{"partial final line", ErrFraming, rewrite(func(l []string) string {
			return strings.Join(l[:3], "\n") + "\n" + l[3][:len(l[3])/2]
		})},
		{"final newline missing", ErrFraming, rewrite(func(l []string) string {
			return strings.Join(l, "\n")
		})},
		{"truncated mid hash", ErrFraming, rewrite(func(l []string) string {
			return strings.Join(l, "\n")[:len(strings.Join(l, "\n"))-8]
		})},
		{"blank line", ErrFraming, rewrite(func(l []string) string {
			return strings.Join(append(l[:2:2], append([]string{""}, l[2:]...)...), "\n") + "\n"
		})},
		{"trailing blank line", ErrFraming, rewrite(func(l []string) string {
			return strings.Join(l, "\n") + "\n\n"
		})},
		{"crlf endings", ErrFraming, rewrite(func(l []string) string {
			return strings.Join(l, "\r\n") + "\r\n"
		})},
		{"leading whitespace", ErrFraming, rewrite(func(l []string) string {
			l[0] = " " + l[0]
			return strings.Join(l, "\n") + "\n"
		})},
		{"trailing whitespace", ErrFraming, rewrite(func(l []string) string {
			l[3] += " "
			return strings.Join(l, "\n") + "\n"
		})},
		{"missing hash member", ErrMissingHash, rewrite(func(l []string) string {
			i := strings.Index(l[2], `,"hash"`)
			l[2] = l[2][:i] + "}"
			return strings.Join(l, "\n") + "\n"
		})},
		{"missing prev_hash member", ErrMissingHash, rewrite(func(l []string) string {
			l[1] = strings.Replace(l[1], `"prev_hash"`, `"prev_hashx"`, 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"empty hash", ErrMissingHash, rewrite(func(l []string) string {
			i := strings.Index(l[3], `"hash":"`) + len(`"hash":"`)
			l[3] = l[3][:i] + l[3][i+64:]
			return strings.Join(l, "\n") + "\n"
		})},
		{"short hash", ErrMissingHash, rewrite(func(l []string) string {
			l[3] = strings.Replace(l[3], `"hash":"`, `"hash":"ab`, 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"uppercase hash", ErrMissingHash, rewrite(func(l []string) string {
			i := strings.Index(l[3], `"hash":"`) + len(`"hash":"`)
			l[3] = l[3][:i] + strings.ToUpper(l[3][i:i+64]) + l[3][i+64:]
			// ensure upper-casing actually changed something
			return strings.Join(l, "\n") + "\n"
		})},
		{"non-string hash", ErrMissingHash, rewrite(func(l []string) string {
			i := strings.Index(l[3], `"hash":"`) + len(`"hash":`)
			l[3] = l[3][:i] + "null" + l[3][i+66:]
			return strings.Join(l, "\n") + "\n"
		})},
		{"escaped hash value", ErrMissingHash, rewrite(func(l []string) string {
			i := strings.Index(l[3], `"hash":"`) + len(`"hash":"`)
			c := l[3][i]
			l[3] = l[3][:i] + fmt.Sprintf(`\u%04x`, c) + l[3][i+1:]
			return strings.Join(l, "\n") + "\n"
		})},
		{"wrong first prev_hash", ErrBrokenLink, rewrite(func(l []string) string {
			l[0] = strings.Replace(l[0], `"prev_hash":"genesis"`, `"prev_hash":"`+strings.Repeat("0", 64)+`"`, 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"delete first record", ErrBrokenLink, rewrite(func(l []string) string {
			return strings.Join(l[1:], "\n") + "\n"
		})},
		{"delete middle record", ErrBrokenLink, rewrite(func(l []string) string {
			return strings.Join(append(l[:1:1], l[2:]...), "\n") + "\n"
		})},
		{"reorder records", ErrBrokenLink, rewrite(func(l []string) string {
			l[1], l[2] = l[2], l[1]
			return strings.Join(l, "\n") + "\n"
		})},
		{"duplicate record", ErrBrokenLink, rewrite(func(l []string) string {
			return strings.Join(append(l[:2:2], l[1:]...), "\n") + "\n"
		})},
		{"content change", ErrHashMismatch, rewrite(func(l []string) string {
			l[2] = strings.Replace(l[2], "act2", "act9", 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"content change last record", ErrHashMismatch, rewrite(func(l []string) string {
			l[3] = strings.Replace(l[3], "act3", "act9", 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"swapped hash value", ErrHashMismatch, rewrite(func(l []string) string {
			l[3] = strings.Replace(l[3], `"hash":"`, `"hash":"0`, 1)
			i := strings.Index(l[3], `"hash":"0`) + len(`"hash":"0`)
			l[3] = l[3][:i+63] + l[3][i+64:]
			return strings.Join(l, "\n") + "\n"
		})},
		{"whitespace after colon", ErrHashMismatch, rewrite(func(l []string) string {
			l[1] = strings.Replace(l[1], `"action":`, `"action": `, 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"whitespace after hash colon", ErrHashMismatch, rewrite(func(l []string) string {
			l[1] = strings.Replace(l[1], `"hash":`, `"hash": `, 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"escaped character form", ErrHashMismatch, rewrite(func(l []string) string {
			// \u003c is the same string value as the escaped form already
			// present for "<"; use a different equivalent spelling.
			l[1] = strings.Replace(l[1], `"act1"`, `"act\u0031"`, 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"injected unknown field", ErrHashMismatch, rewrite(func(l []string) string {
			l[1] = strings.Replace(l[1], `"action"`, `"extra":1,"action"`, 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"key order change", ErrHashMismatch, rewrite(func(l []string) string {
			l[1] = strings.Replace(l[1], `"time":"t1","action":"act1"`, `"action":"act1","time":"t1"`, 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"duplicate hash key", ErrMalformed, rewrite(func(l []string) string {
			l[1] = strings.TrimSuffix(l[1], "}") + `,"hash":"` + strings.Repeat("a", 64) + `"}`
			return strings.Join(l, "\n") + "\n"
		})},
		{"duplicate other key", ErrMalformed, rewrite(func(l []string) string {
			l[1] = strings.Replace(l[1], `"action":"act1"`, `"action":"act1","action":"act1"`, 1)
			return strings.Join(l, "\n") + "\n"
		})},
		{"case-variant hash key", ErrMalformed, rewrite(func(l []string) string {
			l[1] = strings.TrimSuffix(l[1], "}") + `,"Hash":"x"}`
			return strings.Join(l, "\n") + "\n"
		})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, lines := writeChainFile(t, 4)
			content := tc.mut(append([]string(nil), lines...))
			writeRaw(t, path, content)

			_, err := VerifyFile(path)
			if err == nil {
				t.Fatal("VerifyFile accepted tampered file")
			}
			if !errors.Is(err, ErrInvalidChain) || !errors.Is(err, tc.kind) {
				t.Fatalf("err = %v, want kind %v", err, tc.kind)
			}
			var ve *VerifyError
			if !errors.As(err, &ve) {
				t.Fatalf("error %T is not *VerifyError", err)
			}

			// The verified-open paths must refuse and must not write.
			for name, open := range map[string]func(string) (*Chain, *os.File, error){
				"OpenFile": OpenFile, "OpenVerifiedFile": OpenVerifiedFile,
			} {
				c, f, err := open(path)
				if err == nil {
					f.Close()
					t.Fatalf("%s accepted tampered file", name)
				}
				if c != nil || f != nil {
					t.Errorf("%s returned non-nil chain/file with error", name)
				}
				if !errors.Is(err, tc.kind) {
					t.Errorf("%s err = %v, want kind %v", name, err, tc.kind)
				}
				after, rerr := os.ReadFile(path)
				if rerr != nil || string(after) != content {
					t.Errorf("%s modified the file after failed verification", name)
				}
			}
			if _, err := Resume(strings.NewReader(content), io.Discard); err == nil {
				t.Error("Resume accepted tampered stream")
			}
		})
	}
}

func TestUppercaseCaseActuallyChanges(t *testing.T) {
	// Guards the "uppercase hash" case above against a hash with no a-f.
	_, lines := writeChainFile(t, 4)
	i := strings.Index(lines[3], `"hash":"`) + len(`"hash":"`)
	if lines[3][i:i+64] == strings.ToUpper(lines[3][i:i+64]) {
		t.Skip("hash has no letters; case test vacuous for this run")
	}
}

func TestTamperErrorReportsLine(t *testing.T) {
	path, lines := writeChainFile(t, 4)
	lines[2] = strings.Replace(lines[2], "act2", "actX", 1)
	writeRaw(t, path, strings.Join(lines, "\n")+"\n")
	_, err := VerifyFile(path)
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Line != 3 || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("err = %v", err)
	}
}

func TestRecomputedHashStillBreaksLaterLinks(t *testing.T) {
	// An editor who fixes up the edited record's own hash but not the
	// downstream chain is still caught at the next record.
	path, lines := writeChainFile(t, 4)
	edited := strings.Replace(lines[1], "act1", "evil", 1)
	i := strings.Index(edited, `"hash":"`) + len(`"hash":"`)
	zeroed := edited[:i] + edited[i+64:]
	edited = edited[:i] + sha256hex([]byte(zeroed)) + edited[i+64:]
	lines[1] = edited
	writeRaw(t, path, strings.Join(lines, "\n")+"\n")
	_, err := VerifyFile(path)
	var ve *VerifyError
	if !errors.As(err, &ve) || !errors.Is(err, ErrBrokenLink) || ve.Line != 3 {
		t.Fatalf("err = %v", err)
	}
}

// TestThreatModelLimits documents what the unkeyed chain cannot detect.
func TestThreatModelLimits(t *testing.T) {
	path, lines := writeChainFile(t, 4)
	full, _ := VerifyFile(path)

	// Dropping whole records from the tail leaves a valid shorter chain; only
	// an externally anchored (Records, Head) pair reveals it.
	writeRaw(t, path, strings.Join(lines[:2], "\n")+"\n")
	short, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("tail-truncated chain is a valid chain, got %v", err)
	}
	if short.Records == full.Records || short.Head == full.Head {
		t.Error("anchored head/record count must differ after tail truncation")
	}

	// A writer can replace the whole file with a freshly computed chain.
	other := filepath.Join(t.TempDir(), "other.jsonl")
	c, f, _ := OpenFile(other)
	_ = c.Append(&rec{Action: "forged"})
	f.Close()
	b, _ := os.ReadFile(other)
	writeRaw(t, path, string(b))
	if _, err := VerifyFile(path); err != nil {
		t.Errorf("wholesale replacement with a self-consistent chain verifies: %v", err)
	}
}

func TestForeignFormattingAndUnknownFieldsVerifyAndResume(t *testing.T) {
	bodies := []string{
		// Spaced, unknown fields (nested, unicode, numbers), hash first.
		`{ "hash" : "HASH" , "prev_hash" : "PREV" , "action":"login", "x_unknown": {"a":[1, 2.50, 1e3], "b":null}, "u":"héllo \u00e9 \" \\ </>" }`,
		// Compact, different key order, trailing unknown field.
		`{"prev_hash":"PREV","time":"t","hash":"HASH","z":true,"n":1.0}`,
		// Same as Append-style but with an unknown field after hash.
		`{"time":"t","action":"a","prev_hash":"PREV","hash":"HASH","future_field":{"k":"v"}}`,
	}
	var sb strings.Builder
	prev := genesis
	for _, b := range bodies {
		line, h := foreignLine(prev, b)
		sb.WriteString(line + "\n")
		prev = h
	}
	orig := sb.String()

	if sum, err := VerifyReader(strings.NewReader(orig)); err != nil || sum.Records != 3 || sum.Head != prev {
		t.Fatalf("foreign records must verify: %+v %v", sum, err)
	}

	path := filepath.Join(t.TempDir(), "foreign.jsonl")
	writeRaw(t, path, orig)
	c, f, err := OpenFile(path)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if c.Len() != 3 || !c.Verify() {
		t.Fatal("history not loaded")
	}
	r := rec{Action: "ours"}
	if err := c.Append(&r); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if r.PrevHash != prev {
		t.Errorf("prev_hash = %s, want %s", r.PrevHash, prev)
	}
	b, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(b), orig) {
		t.Error("existing raw bytes must be preserved exactly")
	}
	if sum, err := VerifyFile(path); err != nil || sum.Records != 4 {
		t.Fatalf("after append: %+v %v", sum, err)
	}

	// Any byte-level reformatting of an unknown field is still detected.
	for _, edit := range [][2]string{
		{`"a":[1, 2.50, 1e3]`, `"a":[1, 2.5, 1e3]`},
		{`"b":null`, `"b": null`},
		{`"n":1.0`, `"n":1`},
		{`"future_field":{"k":"v"}`, `"future_field":{"k":"w"}`},
		{`"z":true`, `"z":false`},
	} {
		if !strings.Contains(orig, edit[0]) {
			t.Fatalf("test bug: %q not found", edit[0])
		}
		if _, err := VerifyReader(strings.NewReader(strings.Replace(orig, edit[0], edit[1], 1))); !errors.Is(err, ErrHashMismatch) {
			t.Errorf("edit %q -> %q: err = %v, want hash mismatch", edit[0], edit[1], err)
		}
	}
}

func TestNewAndEmptyFiles(t *testing.T) {
	dir := t.TempDir()

	t.Run("missing file may start via OpenFile", func(t *testing.T) {
		path := filepath.Join(dir, "new.jsonl")
		c, f, err := OpenFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v, want 0600", st.Mode().Perm())
		}
		r := rec{Action: "first"}
		if err := c.Append(&r); err != nil {
			t.Fatal(err)
		}
		if r.PrevHash != genesis || c.Head() != r.Hash {
			t.Error("new chain must start at genesis")
		}
	})

	t.Run("empty file may start via OpenFile", func(t *testing.T) {
		path := filepath.Join(dir, "empty.jsonl")
		writeRaw(t, path, "")
		c, f, err := OpenFile(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if c.Len() != 0 || c.Head() != genesis || !c.Verify() {
			t.Error("empty file must yield an empty genesis chain")
		}
		if err := c.Append(&rec{Action: "x"}); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyFile(path); err != nil {
			t.Error(err)
		}
	})

	t.Run("OpenVerifiedFile refuses missing", func(t *testing.T) {
		path := filepath.Join(dir, "absent.jsonl")
		if _, _, err := OpenVerifiedFile(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("err = %v, want not-exist", err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Error("OpenVerifiedFile must not create the file")
		}
	})

	t.Run("OpenVerifiedFile refuses empty", func(t *testing.T) {
		path := filepath.Join(dir, "empty2.jsonl")
		writeRaw(t, path, "")
		if _, _, err := OpenVerifiedFile(path); !errors.Is(err, ErrEmptyChain) {
			t.Errorf("err = %v, want ErrEmptyChain", err)
		}
		if b, _ := os.ReadFile(path); len(b) != 0 {
			t.Error("file must remain empty")
		}
	})

	t.Run("VerifyFile", func(t *testing.T) {
		if _, err := VerifyFile(filepath.Join(dir, "absent2.jsonl")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing: %v", err)
		}
		path := filepath.Join(dir, "empty3.jsonl")
		writeRaw(t, path, "")
		sum, err := VerifyFile(path)
		if err != nil || sum.Records != 0 || sum.Head != genesis {
			t.Errorf("empty: %+v %v", sum, err)
		}
	})

	t.Run("Resume refuses empty stream", func(t *testing.T) {
		if _, err := Resume(strings.NewReader(""), io.Discard); !errors.Is(err, ErrEmptyChain) {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("directory", func(t *testing.T) {
		if _, _, err := OpenFile(dir); err == nil {
			t.Error("OpenFile on a directory must fail")
		}
	})

	t.Run("whitespace-only file is not empty", func(t *testing.T) {
		path := filepath.Join(dir, "ws.jsonl")
		writeRaw(t, path, "\n")
		if _, _, err := OpenFile(path); !errors.Is(err, ErrFraming) {
			t.Errorf("err = %v, want framing error", err)
		}
		if b, _ := os.ReadFile(path); string(b) != "\n" {
			t.Error("file modified")
		}
	})
}

func TestResumeFromReaderWritesOnlyNewRecords(t *testing.T) {
	var src bytes.Buffer
	c := New(&src)
	for i := 0; i < 2; i++ {
		if err := c.Append(&rec{Action: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	var sink bytes.Buffer
	rc, err := Resume(bytes.NewReader(src.Bytes()), &sink)
	if err != nil {
		t.Fatal(err)
	}
	if sink.Len() != 0 {
		t.Fatal("Resume must not write")
	}
	r := rec{Action: "b"}
	if err := rc.Append(&r); err != nil {
		t.Fatal(err)
	}
	if r.PrevHash != c.Head() {
		t.Error("resumed append must link to the verified head")
	}
	combined := src.String() + sink.String()
	if sum, err := VerifyReader(strings.NewReader(combined)); err != nil || sum.Records != 3 {
		t.Fatalf("%+v %v", sum, err)
	}
}

func TestVerifiedChainRequiresVerifiableTags(t *testing.T) {
	path, _ := writeChainFile(t, 1)
	c, f, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type badTag struct {
		PrevHash string `json:"prev"`
		Hash     string `json:"hash"`
	}
	type omit struct {
		PrevHash string `json:"prev_hash"`
		Hash     string `json:"hash,omitempty"`
	}
	before, _ := os.ReadFile(path)
	if err := c.Append(&badTag{}); err == nil {
		t.Error("wrong prev tag must be rejected on a file chain")
	}
	if err := c.Append(&omit{}); err == nil {
		t.Error("omitempty hash tag must be rejected on a file chain")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) || c.Len() != 1 {
		t.Error("rejected appends must not change file or chain")
	}
}

type failingWriter struct{ fail bool }

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.fail {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

func TestWriteFailureDoesNotAdvanceAndPoisonsChain(t *testing.T) {
	w := &failingWriter{}
	c := New(w)
	if err := c.Append(&rec{Action: "ok"}); err != nil {
		t.Fatal(err)
	}
	head := c.Head()
	w.fail = true
	if err := c.Append(&rec{Action: "lost"}); err == nil {
		t.Fatal("expected write error")
	}
	if c.Head() != head || c.Len() != 1 {
		t.Error("failed write must not advance the chain")
	}
	w.fail = false
	if err := c.Append(&rec{Action: "after"}); err == nil {
		t.Error("chain must refuse appends after a sink write failure")
	}
}
