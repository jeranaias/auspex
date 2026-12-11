package audit

import (
	"path/filepath"
	"testing"
)

// BenchmarkWriter_Append measures the cost of an audit chain
// Append, including HMAC computation, JSON marshal, file write,
// and fsync.  This is the per-decision audit write that fires
// on every gate evaluation, every state transition, and every
// tool invocation.
func BenchmarkWriter_Append(b *testing.B) {
	dir := b.TempDir()
	chainPath := filepath.Join(dir, "chain.jsonl")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	w, err := NewWriter(chainPath, key)
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()

	entry := Entry{
		EngagementID: "ENG-bench",
		Kind:         KindCheckResult,
		Stage:        StageAdmission,
		Check:        "OOSAddressCheck",
		Outcome:      OutcomeAllow,
		Detail: map[string]any{
			"target":   "198.51.100.42",
			"tool":     "nmap",
			"category": "recon_active",
			"caller":   "user-jmorgan",
			"reason":   "ALLOW",
		},
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Append(entry); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkVerify measures the cost of full-chain verification
// over a 1k-entry chain. This is the close-engagement /
// post-engagement verifier path.
func BenchmarkVerify(b *testing.B) {
	dir := b.TempDir()
	chainPath := filepath.Join(dir, "chain.jsonl")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	w, _ := NewWriter(chainPath, key)
	for i := 0; i < 1000; i++ {
		_, _ = w.Append(Entry{
			EngagementID: "ENG-bench",
			Kind:         KindCheckResult,
			Outcome:      OutcomeAllow,
		})
	}
	w.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := Verify(chainPath, key)
		if err != nil || !res.Valid {
			b.Fatal("verify failed")
		}
	}
}
