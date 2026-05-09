package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Errors returned by chain operations.
var (
	ErrChainCorrupt    = errors.New("audit chain corrupt: HMAC mismatch")
	ErrSequenceGap     = errors.New("audit chain has a sequence gap")
	ErrLinkBroken      = errors.New("audit chain link broken: prev_hmac mismatch")
	ErrSchemaVersion   = errors.New("audit chain entry has unknown schema_version")
	ErrEmptyChain      = errors.New("audit chain is empty")
)

// HMAC key length: SHA-256 block size for full security; 32 bytes is the
// natural choice. Shorter keys are accepted but discouraged.
const minHMACKeyBytes = 16

// Writer appends entries to an audit chain with HMAC chaining.
//
// Writer is safe for concurrent use. Each Append acquires the writer lock,
// reads the current head HMAC, computes the new entry's HMAC, writes the
// JSONL line, and fsyncs.
type Writer struct {
	path string
	key  []byte

	mu      sync.Mutex
	head    string // hex-encoded HMAC of last appended entry
	nextSeq uint64
}

// NewWriter opens (or creates) an audit chain at path with the given HMAC key.
//
// If the chain already exists, the writer's head and nextSeq are derived
// from the last entry. If the existing chain is corrupt, NewWriter returns
// the corruption error; the operator is expected to investigate before
// continuing to append.
func NewWriter(path string, key []byte) (*Writer, error) {
	if len(key) < minHMACKeyBytes {
		return nil, fmt.Errorf("HMAC key must be at least %d bytes", minHMACKeyBytes)
	}

	w := &Writer{
		path:    path,
		key:     append([]byte(nil), key...),
		nextSeq: 1, // sequences are 1-indexed; genesis is 1
	}

	// If the chain doesn't exist, initialize empty.
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return w, nil
	} else if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}

	// Otherwise, walk the existing chain to find head + sequence.
	head, seq, err := walkLast(path)
	if err != nil {
		return nil, fmt.Errorf("recover chain state: %w", err)
	}
	w.head = head
	w.nextSeq = seq + 1
	return w, nil
}

// walkLast streams the chain to find the last entry's HMAC and sequence.
// It does NOT verify chain integrity; that's Verifier's job.
func walkLast(path string) (head string, seq uint64, err error) {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return "", 0, err
	}
	defer f.Close() //nolint:errcheck

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return "", 0, fmt.Errorf("parse entry: %w", err)
		}
		head = e.ThisHMAC
		seq = e.Sequence
	}
	if err := sc.Err(); err != nil {
		return "", 0, err
	}
	return head, seq, nil
}

// Append records an entry with the next sequence number, computes its HMAC,
// and appends to the chain.
//
// The entry's Sequence, PrevHMAC, ThisHMAC, and (if zero) Timestamp are
// populated by Append; the caller need not set them.
func (w *Writer) Append(e Entry) (Entry, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if e.SchemaVersion == 0 {
		e.SchemaVersion = SchemaVersion
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC().Truncate(time.Microsecond)
	}
	e.Sequence = w.nextSeq
	e.PrevHMAC = w.head

	mac, err := computeHMAC(w.key, &e)
	if err != nil {
		return e, fmt.Errorf("compute hmac: %w", err)
	}
	e.ThisHMAC = mac

	if err := appendJSONL(w.path, &e); err != nil {
		return e, fmt.Errorf("write: %w", err)
	}

	w.head = mac
	w.nextSeq++
	return e, nil
}

// Head returns the most recently appended entry's HMAC (hex), or "" for
// an empty chain.
func (w *Writer) Head() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.head
}

// Sequence returns the sequence number of the next entry to be appended.
func (w *Writer) Sequence() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.nextSeq
}

// Close releases the writer's HMAC key from memory.
func (w *Writer) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.key {
		w.key[i] = 0
	}
	w.key = nil
}

// KeyFingerprint returns a short, non-reversible identifier of an
// HMAC key — the first 8 hex chars of HMAC-SHA-256(key, "fingerprint").
// Useful for migration provenance ("this chain was protected by THAT
// key") without exposing the key itself.
func KeyFingerprint(key []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("fingerprint"))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// computeHMAC computes the HMAC-SHA256 over PrevHMAC || canonical_content(entry).
func computeHMAC(key []byte, e *Entry) (string, error) {
	canon, err := e.canonicalContent()
	if err != nil {
		return "", err
	}
	h := hmac.New(sha256.New, key)
	if e.PrevHMAC != "" {
		prevBytes, err := hex.DecodeString(e.PrevHMAC)
		if err != nil {
			return "", fmt.Errorf("decode prev_hmac: %w", err)
		}
		h.Write(prevBytes)
	}
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func appendJSONL(path string, e *Entry) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640) //nolint:gosec
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck

	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

// --- Verifier ---

// VerifyResult summarizes a chain verification.
type VerifyResult struct {
	Valid         bool
	EntryCount    uint64
	FirstFailure  *VerifyFailure // nil if Valid
	EarliestEntry time.Time
	LatestEntry   time.Time
}

// VerifyFailure describes the first detected chain inconsistency.
type VerifyFailure struct {
	Sequence uint64
	Reason   error
	Detail   string
}

// Verify walks the chain at path and confirms every entry's HMAC against
// the provided key, including the prev_hmac link.
//
// On the first failure, returns a VerifyResult with Valid=false and
// FirstFailure populated. Subsequent entries are not checked because once
// a link is broken, downstream HMACs are also "wrong" — we report the
// earliest break to focus operator attention.
func Verify(path string, key []byte) (VerifyResult, error) {
	if len(key) < minHMACKeyBytes {
		return VerifyResult{}, fmt.Errorf("HMAC key must be at least %d bytes", minHMACKeyBytes)
	}

	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return VerifyResult{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close() //nolint:errcheck

	return verifyReader(f, key)
}

func verifyReader(r io.Reader, key []byte) (VerifyResult, error) {
	res := VerifyResult{Valid: true}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)

	var (
		expectedSeq  uint64 = 1
		previousHMAC string
		first        time.Time
		last         time.Time
	)

	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			res.Valid = false
			res.FirstFailure = &VerifyFailure{
				Sequence: expectedSeq,
				Reason:   ErrChainCorrupt,
				Detail:   fmt.Sprintf("malformed JSON: %v", err),
			}
			return res, nil
		}

		if e.SchemaVersion != SchemaVersion {
			res.Valid = false
			res.FirstFailure = &VerifyFailure{
				Sequence: e.Sequence,
				Reason:   ErrSchemaVersion,
				Detail:   fmt.Sprintf("got schema_version=%d", e.SchemaVersion),
			}
			return res, nil
		}

		if e.Sequence != expectedSeq {
			res.Valid = false
			res.FirstFailure = &VerifyFailure{
				Sequence: e.Sequence,
				Reason:   ErrSequenceGap,
				Detail:   fmt.Sprintf("expected sequence %d, got %d", expectedSeq, e.Sequence),
			}
			return res, nil
		}

		if e.PrevHMAC != previousHMAC {
			res.Valid = false
			res.FirstFailure = &VerifyFailure{
				Sequence: e.Sequence,
				Reason:   ErrLinkBroken,
				Detail:   fmt.Sprintf("expected prev_hmac=%s, got %s", previousHMAC, e.PrevHMAC),
			}
			return res, nil
		}

		expected, err := computeHMAC(key, &e)
		if err != nil {
			return res, err
		}
		if !hmac.Equal([]byte(expected), []byte(e.ThisHMAC)) {
			res.Valid = false
			res.FirstFailure = &VerifyFailure{
				Sequence: e.Sequence,
				Reason:   ErrChainCorrupt,
				Detail:   "this_hmac does not match recomputed value",
			}
			return res, nil
		}

		if first.IsZero() {
			first = e.Timestamp
		}
		last = e.Timestamp

		res.EntryCount++
		previousHMAC = e.ThisHMAC
		expectedSeq++
	}
	if err := sc.Err(); err != nil {
		return res, err
	}

	res.EarliestEntry = first
	res.LatestEntry = last
	if res.EntryCount == 0 {
		res.Valid = false
		res.FirstFailure = &VerifyFailure{Reason: ErrEmptyChain}
	}
	return res, nil
}
