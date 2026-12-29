// Copyright 2026 open-security-platform Authors.
// SPDX-License-Identifier: AGPL-3.0-only

// Package audit provides a shared tamper-evident, hash-chained audit trail
// used across open-security-platform components.
//
// A Chain links arbitrary JSON-serializable record structs into an append-only
// sequence. Each record must be a struct (passed by pointer) with two string
// fields named "PrevHash" and "Hash". Append sets PrevHash to the previous
// record's hash, computes Hash = sha256 over the record's JSON encoding with
// the Hash field zeroed, and writes one JSON object per line. Verify re-walks
// the in-memory chain to detect any tampering or reordering.
//
// # Resuming and verifying files
//
// Chains persisted to a file can be re-verified and resumed. VerifyFile and
// VerifyReader validate a JSONL stream from genesis: every line must be framed
// as exactly one JSON object terminated by a single "\n" (no blank lines, no
// CRLF, no surrounding whitespace, no partial final line); the top-level
// "prev_hash" and "hash" members must each appear exactly once as plain
// strings; prev_hash must equal "genesis" for the first record and the
// previous record's hash afterwards; and hash must equal sha256 over the exact
// raw bytes of the line with only the top-level hash value replaced by "".
// Because the raw bytes are hashed (nothing is re-encoded), unknown fields,
// key order, number formatting and whitespace are all covered: changing any of
// them is detected, and valid records written by other producers with extra
// fields or different formatting verify as written.
//
// OpenFile, OpenVerifiedFile and Resume verify existing content in full before
// returning a Chain whose history and head hash are loaded, so the next
// Append links correctly and Verify covers the whole file. No bytes are
// written to a file that fails verification.
//
// # Threat model
//
// The hashes are unkeyed SHA-256. The chain detects accidental corruption and
// edits that do not recompute the downstream hashes (content changes,
// deletion or reordering of records in the middle, partial writes). It does
// NOT stop a party able to write the file from replacing it wholesale with a
// freshly computed, internally consistent chain, nor from truncating whole
// records off the tail (the shorter file is a valid chain). Detecting those
// requires anchoring the head (Summary.Records and Summary.Head) somewhere the
// writer cannot modify, or a keyed/signed scheme; this package provides
// neither. Verification and resume are also not safe against another process
// appending to the same file concurrently.
//
// Components keep their own domain-specific record types (and JSON shapes);
// this package supplies only the chaining, hashing, serialization and
// verification engine so that logic is not duplicated per component.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"sync"
)

// genesis is the prev_hash seeded into the first record of a chain.
const genesis = "genesis"

// JSON member names carrying the chain links in persisted records.
const (
	keyHash = "hash"
	keyPrev = "prev_hash"
)

// Sentinel errors reported (wrapped in a *VerifyError) by the verifying APIs.
// Use errors.Is to classify a failure.
var (
	// ErrInvalidChain is matched by every verification failure.
	ErrInvalidChain = errors.New("audit: invalid chain")
	// ErrFraming: partial final line, blank line, CR/whitespace around a
	// record, or a line that is not a single JSON object.
	ErrFraming = errors.New("audit: bad line framing")
	// ErrMalformed: the line is not valid JSON, or has duplicate or
	// ambiguous top-level members.
	ErrMalformed = errors.New("audit: malformed record")
	// ErrMissingHash: hash or prev_hash is absent or not a well-formed value.
	ErrMissingHash = errors.New("audit: missing or invalid hash")
	// ErrHashMismatch: the stored hash does not match the record content.
	ErrHashMismatch = errors.New("audit: hash mismatch")
	// ErrBrokenLink: prev_hash does not match the preceding record's hash
	// (deletion, insertion, reordering or a wrong genesis).
	ErrBrokenLink = errors.New("audit: broken prev_hash link")
	// ErrEmptyChain: a strict open found no records.
	ErrEmptyChain = errors.New("audit: no records")
)

// VerifyError describes the first verification failure. Line is 1-based.
type VerifyError struct {
	Line   int
	Kind   error
	Detail string
}

func (e *VerifyError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("audit: line %d: %s: %s", e.Line, strings.TrimPrefix(e.Kind.Error(), "audit: "), e.Detail)
	}
	return fmt.Sprintf("%s: %s", e.Kind.Error(), e.Detail)
}

// Unwrap lets errors.Is match both ErrInvalidChain and the specific Kind.
func (e *VerifyError) Unwrap() []error { return []error{ErrInvalidChain, e.Kind} }

// Summary describes a verified chain.
type Summary struct {
	// Records is the number of records verified.
	Records int
	// Head is the hash of the last record, or "genesis" for an empty chain.
	// Store it (and Records) outside the writer's reach to detect tail
	// truncation or whole-file replacement; see the package threat model.
	Head string
}

// Chain is an append-only, hash-chained audit writer. The zero value is not
// usable; construct with New, OpenFile, OpenVerifiedFile or Resume.
type Chain struct {
	mu       sync.Mutex
	w        io.Writer
	prevHash string
	// strictKeys requires Append'd records to encode their link fields as
	// exactly "prev_hash" and "hash" so the output stays verifiable by
	// VerifyFile. Set for chains bound to a verified file.
	strictKeys bool
	// broken is set when a sink write fails; the sink may hold a partial
	// line, so further appends are refused rather than corrupting the chain.
	broken error

	// Per-record state retained so Verify can re-walk the chain without
	// re-reading the sink. content[i] is the JSON of record i with its Hash
	// value zeroed (for resumed records, the exact raw line bytes with only
	// the hash value zeroed); prevs[i] is the prev_hash embedded in record i;
	// hashes[i] is record i's hash.
	content [][]byte
	prevs   []string
	hashes  []string
}

// New returns a fresh Chain that writes JSONL to w, starting at genesis. A nil
// w discards output; the in-memory chain is still maintained so Verify works.
// New performs no verification of anything already in w: to continue an
// existing log use Resume or OpenFile.
func New(w io.Writer) *Chain {
	return &Chain{w: w, prevHash: genesis}
}

// OpenFile opens an append-only audit file with mode 0600 and returns a Chain
// writing to it plus the file handle, which the caller closes.
//
// A missing or empty file starts a new chain at genesis. A nonempty file is
// read and fully verified (see VerifyReader) before anything is appended; if
// verification fails the file is left untouched and a *VerifyError is
// returned. On success the chain holds the verified history, so Verify covers
// the whole file and the next Append links to its last record.
func OpenFile(path string) (*Chain, *os.File, error) {
	return openFile(path, true)
}

// OpenVerifiedFile is like OpenFile but never starts a new chain: the file
// must already exist and contain at least one record (ErrEmptyChain
// otherwise).
func OpenVerifiedFile(path string) (*Chain, *os.File, error) {
	return openFile(path, false)
}

func openFile(path string, allowNew bool) (*Chain, *os.File, error) {
	const flags = os.O_RDWR | os.O_APPEND
	f, err := os.OpenFile(path, flags, 0o600)
	if errors.Is(err, os.ErrNotExist) && allowNew {
		// O_EXCL: never adopt a file that appeared since the check above.
		f, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			f, err = os.OpenFile(path, flags, 0o600)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*Chain, *os.File, error) {
		_ = f.Close()
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !st.Mode().IsRegular() {
		return fail(fmt.Errorf("audit: %s is not a regular file", path))
	}
	// Read through the same handle that will append, so the verified bytes
	// and the append target are the same open file. (Writes use O_APPEND.)
	c, err := resume(f, f, allowNew)
	if err != nil {
		return fail(err)
	}
	c.strictKeys = true
	return c, f, nil
}

// Resume reads a JSONL audit stream from r, verifies it in full, and returns a
// Chain that continues it, writing new records to w (which may be nil). r must
// contain at least one record (ErrEmptyChain otherwise); use New to start a
// new chain. Nothing is written to w by Resume.
func Resume(r io.Reader, w io.Writer) (*Chain, error) {
	c, err := resume(r, w, false)
	if err != nil {
		return nil, err
	}
	c.strictKeys = true
	return c, nil
}

func resume(r io.Reader, w io.Writer, allowEmpty bool) (*Chain, error) {
	c := &Chain{w: w, prevHash: genesis}
	n, err := scan(r, c)
	if err != nil {
		return nil, err
	}
	if n == 0 && !allowEmpty {
		return nil, &VerifyError{Kind: ErrEmptyChain, Detail: "no records to resume"}
	}
	return c, nil
}

// VerifyFile verifies the JSONL audit file at path from genesis without
// modifying it. A missing file is an error; an empty file verifies as a chain
// of zero records.
func VerifyFile(path string) (Summary, error) {
	f, err := os.Open(path)
	if err != nil {
		return Summary{}, err
	}
	defer f.Close()
	return VerifyReader(f)
}

// VerifyReader verifies a JSONL audit stream from genesis; see the package
// documentation for exactly what is checked. On failure the error is a
// *VerifyError identifying the first bad line.
func VerifyReader(r io.Reader) (Summary, error) {
	c := &Chain{prevHash: genesis}
	n, err := scan(r, c)
	if err != nil {
		return Summary{}, err
	}
	return Summary{Records: n, Head: c.prevHash}, nil
}

// scan reads all of r and loads every verified record into c.
func scan(r io.Reader, c *Chain) (int, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, fmt.Errorf("audit: read: %w", err)
	}
	if len(data) == 0 {
		return 0, nil
	}
	if data[len(data)-1] != '\n' {
		return 0, &VerifyError{
			Line:   bytes.Count(data, []byte{'\n'}) + 1,
			Kind:   ErrFraming,
			Detail: "final line is not newline-terminated (partial write or truncation)",
		}
	}
	data = data[:len(data)-1]
	prev := genesis
	lineNo := 0
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		lineNo++
		rec, err := parseRecord(line)
		if err != nil {
			var ve *VerifyError
			if errors.As(err, &ve) {
				ve.Line = lineNo
			}
			return 0, err
		}
		if rec.prev != prev {
			return 0, &VerifyError{Line: lineNo, Kind: ErrBrokenLink,
				Detail: fmt.Sprintf("prev_hash %q does not match preceding hash %q", rec.prev, prev)}
		}
		if got := sha256hex(rec.zeroed); got != rec.hash {
			return 0, &VerifyError{Line: lineNo, Kind: ErrHashMismatch,
				Detail: "stored hash does not match record content"}
		}
		c.content = append(c.content, rec.zeroed)
		c.prevs = append(c.prevs, rec.prev)
		c.hashes = append(c.hashes, rec.hash)
		prev = rec.hash
	}
	c.prevHash = prev
	return lineNo, nil
}

type parsedRecord struct {
	prev, hash string
	zeroed     []byte // raw line with only the top-level hash value set to ""
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// plainString decodes a raw JSON string token that contains no escapes.
func plainString(raw []byte) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	s := string(raw[1 : len(raw)-1])
	if strings.ContainsAny(s, "\\\"") {
		return "", false
	}
	return s, true
}

func framing(detail string) error {
	return &VerifyError{Kind: ErrFraming, Detail: detail}
}

func malformed(detail string) error {
	return &VerifyError{Kind: ErrMalformed, Detail: detail}
}

// parseRecord strictly parses one line (without its newline), locating the
// raw byte span of the top-level hash value so it can be zeroed in place.
func parseRecord(line []byte) (parsedRecord, error) {
	if len(line) == 0 {
		return parsedRecord{}, framing("blank line")
	}
	if line[0] != '{' || line[len(line)-1] != '}' {
		return parsedRecord{}, framing("line must be exactly one JSON object with no surrounding whitespace")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return parsedRecord{}, malformed("not a JSON object")
	}
	var (
		prevRaw, hashRaw   []byte
		hashStart, hashEnd int
		seen               = map[string]bool{}
		havePrev, haveHash bool
	)
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return parsedRecord{}, malformed(err.Error())
		}
		key, ok := kt.(string)
		if !ok {
			return parsedRecord{}, malformed("non-string object key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return parsedRecord{}, malformed(err.Error())
		}
		if seen[key] {
			return parsedRecord{}, malformed(fmt.Sprintf("duplicate member %q", key))
		}
		seen[key] = true
		if key != keyHash && key != keyPrev &&
			(strings.EqualFold(key, keyHash) || strings.EqualFold(key, keyPrev)) {
			// Go's decoder matches members case-insensitively, so this
			// would be ambiguous with the real link fields.
			return parsedRecord{}, malformed(fmt.Sprintf("ambiguous member %q", key))
		}
		end := int(dec.InputOffset())
		switch key {
		case keyHash:
			haveHash, hashRaw, hashStart, hashEnd = true, raw, end-len(raw), end
		case keyPrev:
			havePrev, prevRaw = true, raw
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return parsedRecord{}, malformed("unterminated object")
	}
	if _, err := dec.Token(); err != io.EOF || int(dec.InputOffset()) != len(line) {
		return parsedRecord{}, malformed("trailing data after record")
	}
	if !havePrev || !haveHash {
		return parsedRecord{}, &VerifyError{Kind: ErrMissingHash, Detail: "missing hash or prev_hash member"}
	}
	hash, ok := plainString(hashRaw)
	if !ok || !isHex64(hash) {
		return parsedRecord{}, &VerifyError{Kind: ErrMissingHash, Detail: "hash is not a 64-char lowercase hex string"}
	}
	prev, ok := plainString(prevRaw)
	if !ok || (prev != genesis && !isHex64(prev)) {
		return parsedRecord{}, &VerifyError{Kind: ErrMissingHash, Detail: "prev_hash is not \"genesis\" or a 64-char lowercase hex string"}
	}
	zeroed := make([]byte, 0, len(line)-len(hashRaw)+2)
	zeroed = append(zeroed, line[:hashStart]...)
	zeroed = append(zeroed, '"', '"')
	zeroed = append(zeroed, line[hashEnd:]...)
	return parsedRecord{prev: prev, hash: hash, zeroed: zeroed}, nil
}

// linkTag reports the JSON member name (and whether options are present) the
// struct field encodes under.
func linkTag(t reflect.Type, field string) string {
	sf, ok := t.FieldByName(field)
	if !ok {
		return ""
	}
	tag, ok := sf.Tag.Lookup("json")
	if !ok {
		return sf.Name
	}
	return tag
}

// Append links record into the chain and writes it as one JSON line. record
// must be a non-nil pointer to a struct with settable string fields PrevHash
// and Hash. On success the record's PrevHash and Hash fields are populated.
//
// For chains bound to a file or stream via OpenFile, OpenVerifiedFile or
// Resume the fields must encode as `json:"prev_hash"` and `json:"hash"`
// (no options such as omitempty), so the persisted line remains verifiable.
//
// If writing to the sink fails the chain refuses all further appends, because
// the sink may now end in a partial line.
func (c *Chain) Append(record any) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.broken != nil {
		return fmt.Errorf("audit: chain unusable after write failure: %w", c.broken)
	}

	v := reflect.ValueOf(record)
	if v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return fmt.Errorf("audit: nil record pointer")
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return fmt.Errorf("audit: record must be a struct, got %s", v.Kind())
	}
	prevF := v.FieldByName("PrevHash")
	hashF := v.FieldByName("Hash")
	if !prevF.IsValid() || !hashF.IsValid() ||
		prevF.Kind() != reflect.String || hashF.Kind() != reflect.String ||
		!prevF.CanSet() || !hashF.CanSet() {
		return fmt.Errorf("audit: record must have settable string fields PrevHash and Hash")
	}
	if c.strictKeys {
		if linkTag(v.Type(), "PrevHash") != keyPrev || linkTag(v.Type(), "Hash") != keyHash {
			return fmt.Errorf("audit: record PrevHash/Hash must be tagged json:%q/json:%q for a verified chain", keyPrev, keyHash)
		}
	}

	prevF.SetString(c.prevHash)
	hashF.SetString("")

	content, err := json.Marshal(v.Interface())
	if err != nil {
		return fmt.Errorf("audit: marshal record: %w", err)
	}
	h := sha256hex(content)
	hashF.SetString(h)

	out, err := json.Marshal(v.Interface())
	if err != nil {
		return fmt.Errorf("audit: marshal record: %w", err)
	}

	if c.w != nil {
		if _, err := c.w.Write(append(out, '\n')); err != nil {
			c.broken = err
			return fmt.Errorf("audit: write: %w", err)
		}
	}
	c.prevs = append(c.prevs, c.prevHash)
	c.content = append(c.content, content)
	c.hashes = append(c.hashes, h)
	c.prevHash = h
	return nil
}

// Verify re-walks the in-memory chain, confirming both hash integrity and
// prev_hash linkage. It returns true for an empty chain. For a chain opened
// with OpenFile, OpenVerifiedFile or Resume the walk covers the loaded
// history as well as records appended since.
func (c *Chain) Verify() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	prev := genesis
	for i := range c.hashes {
		if c.prevs[i] != prev {
			return false
		}
		if sha256hex(c.content[i]) != c.hashes[i] {
			return false
		}
		prev = c.hashes[i]
	}
	return true
}

// Len returns the number of records in the chain (loaded plus appended).
func (c *Chain) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.hashes)
}

// Head returns the hash of the last record, or "genesis" for an empty chain.
func (c *Chain) Head() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.prevHash
}

// Tamper corrupts the stored content of the record at index i (for tests and
// tamper-detection demonstrations). It returns false if i is out of range.
func (c *Chain) Tamper(i int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if i < 0 || i >= len(c.content) {
		return false
	}
	c.content[i] = append(append([]byte{}, c.content[i]...), 'x')
	return true
}

func sha256hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
