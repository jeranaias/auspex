// Package stress is the auspex multi-engagement stress harness.
//
// What it validates:
//
//   - Per-engagement audit chain isolation under concurrent
//     write load (a compromise of one engagement's HMAC key
//     cannot forge entries against any other -- the federal
//     defensibility property the registry exists to provide,
//     stress-tested).
//   - Sustained chain-write rate under N concurrent engagements
//     each producing M entries.
//   - No data races under -race (no shared mutable state across
//     engagement boundaries, ever).
//   - The DiskRegistry caches a single Writer per engagement
//     even under burst concurrent For() calls -- two writers
//     to the same file would diverge.
//
// Not benchmarks (those live in internal/{gate,audit}/bench_test.go).
// These are pass/fail correctness tests under load -- a regression
// that introduced cross-engagement contamination would fail here.
//
// `-short` skips these for fast CI; full CI runs them under the
// 5-minute timeout.
package stress

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/audit"
)

// TestStress_ConcurrentEngagementWrites confirms 50 engagements
// running in parallel with 100 chain entries each produce 50
// independently-verifiable chains.
func TestStress_ConcurrentEngagementWrites(t *testing.T) {
	if testing.Short() {
		t.Skip("stress harness skipped in -short")
	}
	const (
		engagements   = 50
		entriesPerEng = 100
	)
	dir := t.TempDir()
	chainRoot := filepath.Join(dir, "chains")
	keyDir := filepath.Join(dir, "keys")
	reg, err := audit.NewDiskRegistry(chainRoot, keyDir)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	var (
		wg          sync.WaitGroup
		writeErrors atomic.Int64
		totalWrites atomic.Int64
	)
	start := time.Now()

	wg.Add(engagements)
	for i := 0; i < engagements; i++ {
		go func(idx int) {
			defer wg.Done()
			engID := makeEngID(idx)
			w, err := reg.For(engID)
			if err != nil {
				writeErrors.Add(1)
				return
			}
			for j := 0; j < entriesPerEng; j++ {
				if _, err := w.Append(audit.Entry{
					EngagementID: engID,
					Kind:         audit.KindCheckResult,
					Stage:        audit.StageAdmission,
					Check:        "OOSAddressCheck",
					Outcome:      audit.OutcomeAllow,
					Detail: map[string]any{
						"target":      "198.51.100.42",
						"tool":        "stress",
						"sequence_in": j,
					},
				}); err != nil {
					writeErrors.Add(1)
					return
				}
				totalWrites.Add(1)
			}
		}(i)
	}
	wg.Wait()
	dur := time.Since(start)

	if got := writeErrors.Load(); got != 0 {
		t.Fatalf("write errors during stress: %d", got)
	}
	expected := int64(engagements * entriesPerEng)
	if got := totalWrites.Load(); got != expected {
		t.Fatalf("totalWrites = %d, want %d", got, expected)
	}

	rate := float64(totalWrites.Load()) / dur.Seconds()
	t.Logf("stress: %d engagements x %d entries = %d writes in %s (%.0f writes/sec aggregate)",
		engagements, entriesPerEng, totalWrites.Load(), dur, rate)

	// Verify each chain independently.
	for i := 0; i < engagements; i++ {
		engID := makeEngID(i)
		res, err := reg.Verify(engID)
		if err != nil {
			t.Errorf("Verify %s: %v", engID, err)
			continue
		}
		if !res.Valid {
			t.Errorf("%s chain invalid: %+v", engID, res.FirstFailure)
		}
		if int(res.EntryCount) != entriesPerEng {
			t.Errorf("%s entries = %d, want %d", engID, res.EntryCount, entriesPerEng)
		}
	}
}

// TestStress_CrossKeyVerificationFails confirms that EVERY pair
// of engagements (i, j) where i != j has the property: chain_i
// does not verify under key_j. If any pair verifies, the
// registry is broken.
func TestStress_CrossKeyVerificationFails(t *testing.T) {
	if testing.Short() {
		t.Skip("stress harness skipped in -short")
	}
	const engagements = 5 // O(n^2) verifications; keep small
	dir := t.TempDir()
	chainRoot := filepath.Join(dir, "c")
	keyDirPath := filepath.Join(dir, "k")
	reg, err := audit.NewDiskRegistry(chainRoot, keyDirPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	type entry struct {
		id        string
		chainPath string
		key       []byte
	}
	chains := make([]entry, 0, engagements)

	for i := 0; i < engagements; i++ {
		engID := makeEngID(i)
		w, err := reg.For(engID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(audit.Entry{
			EngagementID: engID,
			Kind:         audit.KindStateTransition,
			Detail:       map[string]any{"i": i},
		}); err != nil {
			t.Fatal(err)
		}
		chainPath, err := reg.ChainPath(engID)
		if err != nil {
			t.Fatal(err)
		}
		key, err := readEngagementKey(keyDirPath, engID)
		if err != nil {
			t.Fatal(err)
		}
		chains = append(chains, entry{id: engID, chainPath: chainPath, key: key})
	}

	// Each chain verifies under its OWN key.
	for _, c := range chains {
		res, err := audit.Verify(c.chainPath, c.key)
		if err != nil {
			t.Errorf("Verify %s with own key: %v", c.id, err)
		}
		if !res.Valid {
			t.Errorf("%s chain invalid under own key", c.id)
		}
	}

	// Cross-key: every (owner, target) pair where owner != target
	// must NOT verify.
	for _, owner := range chains {
		for _, target := range chains {
			if owner.id == target.id {
				continue
			}
			res, err := audit.Verify(target.chainPath, owner.key)
			if err == nil && res.Valid {
				t.Errorf("FEDERAL DEFENSIBILITY BREAK: chain %s verifies under %s's key",
					target.id, owner.id)
			}
		}
	}
}

// TestStress_ConcurrentForReturnsCachedWriter is a regression
// test on DiskRegistry caching under concurrent For() calls for
// the SAME engagement. Without the cache, two goroutines would
// produce two writers writing to the same file with diverging
// in-memory chain heads.
func TestStress_ConcurrentForReturnsCachedWriter(t *testing.T) {
	if testing.Short() {
		t.Skip("stress harness skipped in -short")
	}
	const goroutines = 100
	dir := t.TempDir()
	reg, err := audit.NewDiskRegistry(filepath.Join(dir, "c"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	results := make([]*audit.Writer, goroutines)
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(idx int) {
			defer wg.Done()
			w, err := reg.For("eng-stress-shared")
			if err != nil {
				t.Errorf("For: %v", err)
				return
			}
			results[idx] = w
		}(i)
	}
	wg.Wait()

	for i := 1; i < goroutines; i++ {
		if results[i] != results[0] {
			t.Fatalf("goroutine %d got a different writer than goroutine 0 (cache broken)", i)
		}
	}

	// Concurrent appends from every goroutine through the same
	// cached writer; writer.mu serialises so no torn writes.
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(idx int) {
			defer wg.Done()
			if _, err := results[idx].Append(audit.Entry{
				EngagementID: "eng-stress-shared",
				Kind:         audit.KindCheckResult,
				Outcome:      audit.OutcomeAllow,
				Detail:       map[string]any{"goroutine": idx},
			}); err != nil {
				t.Errorf("Append: %v", err)
			}
		}(i)
	}
	wg.Wait()

	res, err := reg.Verify("eng-stress-shared")
	if err != nil {
		t.Fatalf("Verify shared: %v", err)
	}
	if !res.Valid {
		t.Fatalf("shared chain corrupted under burst: %+v", res.FirstFailure)
	}
	if res.EntryCount != uint64(goroutines) {
		t.Errorf("EntryCount = %d, want %d", res.EntryCount, goroutines)
	}
}

func makeEngID(i int) string {
	return fmt.Sprintf("eng-stress-%03d", i)
}

func readEngagementKey(keyDir, engID string) ([]byte, error) {
	path := filepath.Join(keyDir, engID+".hex")
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(data)))
}
