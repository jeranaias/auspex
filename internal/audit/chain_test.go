package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fixedKey returns a deterministic 32-byte HMAC key for tests.
func fixedKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

func tempChain(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	return filepath.Join(dir, "chain.jsonl")
}

func TestChain_RoundTrip(t *testing.T) {
	path := tempChain(t)
	w, err := NewWriter(path, fixedKey())
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	const n = 10
	for i := 0; i < n; i++ {
		_, err := w.Append(Entry{
			EngagementID: "eng-2026-0517-test",
			Kind:         KindCheckResult,
			Stage:        StageAdmission,
			Check:        "OOSAddressCheck",
			Outcome:      OutcomeAllow,
			Detail: map[string]any{
				"target": "10.0.0.1",
				"index":  i,
			},
		})
		if err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	res, err := Verify(path, fixedKey())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid {
		t.Errorf("expected valid chain; got failure: %+v", res.FirstFailure)
	}
	if res.EntryCount != n {
		t.Errorf("EntryCount: got %d, want %d", res.EntryCount, n)
	}
}

func TestChain_HeadAndSequence(t *testing.T) {
	path := tempChain(t)
	w, _ := NewWriter(path, fixedKey())

	if w.Head() != "" {
		t.Errorf("empty chain Head: got %q, want empty", w.Head())
	}
	if w.Sequence() != 1 {
		t.Errorf("empty chain Sequence: got %d, want 1", w.Sequence())
	}

	e, err := w.Append(Entry{EngagementID: "eng-test", Kind: KindCheckResult})
	if err != nil {
		t.Fatal(err)
	}
	if w.Head() != e.ThisHMAC {
		t.Errorf("Head not updated after Append")
	}
	if w.Sequence() != 2 {
		t.Errorf("Sequence not advanced: got %d, want 2", w.Sequence())
	}
}

func TestChain_Resume(t *testing.T) {
	path := tempChain(t)

	// First writer: append 5 entries
	w1, _ := NewWriter(path, fixedKey())
	for i := 0; i < 5; i++ {
		_, err := w1.Append(Entry{EngagementID: "eng-test", Kind: KindCheckResult})
		if err != nil {
			t.Fatal(err)
		}
	}
	headAfter5 := w1.Head()
	w1.Close()

	// Second writer: opens existing chain, picks up where it left off
	w2, err := NewWriter(path, fixedKey())
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if w2.Head() != headAfter5 {
		t.Errorf("Head on resume: got %q, want %q", w2.Head(), headAfter5)
	}
	if w2.Sequence() != 6 {
		t.Errorf("Sequence on resume: got %d, want 6", w2.Sequence())
	}

	// Append more, verify whole chain
	for i := 0; i < 3; i++ {
		_, err := w2.Append(Entry{EngagementID: "eng-test", Kind: KindCheckResult})
		if err != nil {
			t.Fatal(err)
		}
	}

	res, _ := Verify(path, fixedKey())
	if !res.Valid || res.EntryCount != 8 {
		t.Errorf("post-resume chain invalid: %+v", res)
	}
}

func TestChain_TamperedEntryFails(t *testing.T) {
	path := tempChain(t)
	w, _ := NewWriter(path, fixedKey())
	for i := 0; i < 5; i++ {
		_, _ = w.Append(Entry{EngagementID: "eng-test", Kind: KindCheckResult})
	}
	w.Close()

	// Tamper with entry 3 (1-indexed)
	data, _ := os.ReadFile(path)
	tampered := strings.Replace(
		string(data),
		`"engagement_id":"eng-test"`,
		`"engagement_id":"eng-tampered"`,
		1, // only the first occurrence; would tamper entry 1
	)
	_ = os.WriteFile(path, []byte(tampered), 0o600)

	res, err := Verify(path, fixedKey())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Valid {
		t.Fatal("expected verification failure on tampered chain")
	}
	if res.FirstFailure == nil {
		t.Fatal("FirstFailure not populated")
	}
	if res.FirstFailure.Sequence != 1 {
		t.Errorf("expected failure at sequence 1, got %d", res.FirstFailure.Sequence)
	}
}

func TestChain_BrokenLinkFails(t *testing.T) {
	path := tempChain(t)
	w, _ := NewWriter(path, fixedKey())
	for i := 0; i < 5; i++ {
		_, _ = w.Append(Entry{EngagementID: "eng-test", Kind: KindCheckResult})
	}
	w.Close()

	// Tamper with entry 3's prev_hmac to break the link
	data, _ := os.ReadFile(path)
	lines := strings.Split(string(data), "\n")
	// lines[2] is entry 3 (0-indexed). Replace its prev_hmac.
	lines[2] = strings.Replace(lines[2],
		`"prev_hmac":"`,
		`"prev_hmac":"deadbeef`, 1)
	_ = os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600)

	res, err := Verify(path, fixedKey())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Valid {
		t.Fatal("expected failure on broken link")
	}
	// First failure detected; might be hmac mismatch or link error.
	if res.FirstFailure.Sequence != 3 {
		t.Errorf("expected failure at sequence 3, got %d", res.FirstFailure.Sequence)
	}
}

func TestChain_WrongKeyFails(t *testing.T) {
	path := tempChain(t)
	w, _ := NewWriter(path, fixedKey())
	_, _ = w.Append(Entry{EngagementID: "eng-test", Kind: KindCheckResult})
	w.Close()

	wrongKey := make([]byte, 32)
	for i := range wrongKey {
		wrongKey[i] = 0xFF
	}

	res, _ := Verify(path, wrongKey)
	if res.Valid {
		t.Fatal("expected failure with wrong key")
	}
}

func TestVerify_EmptyChain(t *testing.T) {
	path := tempChain(t)
	_ = os.WriteFile(path, []byte(""), 0o600)

	res, err := Verify(path, fixedKey())
	if err != nil {
		t.Fatal(err)
	}
	if res.Valid {
		t.Fatal("empty chain should not be Valid")
	}
	if !errors.Is(res.FirstFailure.Reason, ErrEmptyChain) {
		t.Errorf("expected ErrEmptyChain, got %v", res.FirstFailure.Reason)
	}
}

func TestNewWriter_RejectsShortKey(t *testing.T) {
	short := make([]byte, 8)
	_, err := NewWriter(tempChain(t), short)
	if err == nil {
		t.Fatal("expected error on short key")
	}
}

func TestVerify_RejectsShortKey(t *testing.T) {
	short := make([]byte, 8)
	_, err := Verify(tempChain(t), short)
	if err == nil {
		t.Fatal("expected error on short key")
	}
}

func TestChain_SequenceAndTimestampPopulated(t *testing.T) {
	path := tempChain(t)
	w, _ := NewWriter(path, fixedKey())

	before := time.Now().UTC().Truncate(time.Microsecond)
	e, err := w.Append(Entry{EngagementID: "eng-test", Kind: KindCheckResult})
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now().UTC().Add(time.Second)

	if e.Sequence != 1 {
		t.Errorf("Sequence: got %d, want 1", e.Sequence)
	}
	if e.Timestamp.Before(before) || e.Timestamp.After(after) {
		t.Errorf("Timestamp not populated correctly: got %v (before=%v after=%v)",
			e.Timestamp, before, after)
	}
	if e.PrevHMAC != "" {
		t.Errorf("genesis entry PrevHMAC: got %q, want empty", e.PrevHMAC)
	}
	if e.ThisHMAC == "" {
		t.Error("ThisHMAC not populated")
	}
}

func TestChain_ConcurrentAppendsSerialized(t *testing.T) {
	path := tempChain(t)
	w, _ := NewWriter(path, fixedKey())

	const n = 50
	done := make(chan error, n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			_, err := w.Append(Entry{
				EngagementID: "eng-test",
				Kind:         KindCheckResult,
				Detail:       map[string]any{"i": i},
			})
			done <- err
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-done; err != nil {
			t.Fatalf("concurrent append: %v", err)
		}
	}

	res, _ := Verify(path, fixedKey())
	if !res.Valid {
		t.Errorf("concurrent appends produced invalid chain: %+v", res.FirstFailure)
	}
	if res.EntryCount != n {
		t.Errorf("EntryCount: got %d, want %d", res.EntryCount, n)
	}
}
