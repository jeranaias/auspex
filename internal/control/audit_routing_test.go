package control

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/audit"
)

func mustExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected file at %s: %v", path, err)
	}
}

func readKey(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return key
}

// TestAppendAudit_RoutesPerEngagement verifies that when the server
// holds a DiskRegistry, audit appends for two different engagements
// land in two distinct chain files with two distinct keys. This is the
// core federal-defensibility property the registry exists to provide.
func TestAppendAudit_RoutesPerEngagement(t *testing.T) {
	dir := t.TempDir()
	chainRoot := filepath.Join(dir, "chains")
	keyDir := filepath.Join(dir, "keys")

	reg, err := audit.NewDiskRegistry(chainRoot, keyDir)
	if err != nil {
		t.Fatalf("NewDiskRegistry: %v", err)
	}
	defer reg.Close()

	srv := &Server{auditRegistry: reg}

	if err := srv.appendAudit("ENG-A", audit.Entry{
		Kind:    audit.KindStateTransition,
		Outcome: audit.OutcomeRecord,
		Detail:  map[string]any{"actor": "user-a"},
	}); err != nil {
		t.Fatalf("appendAudit ENG-A: %v", err)
	}

	if err := srv.appendAudit("ENG-B", audit.Entry{
		Kind:    audit.KindStateTransition,
		Outcome: audit.OutcomeRecord,
		Detail:  map[string]any{"actor": "user-b"},
	}); err != nil {
		t.Fatalf("appendAudit ENG-B: %v", err)
	}

	chainA := filepath.Join(chainRoot, "ENG-A", "chain.jsonl")
	chainB := filepath.Join(chainRoot, "ENG-B", "chain.jsonl")
	keyA := filepath.Join(keyDir, "ENG-A.hex")
	keyB := filepath.Join(keyDir, "ENG-B.hex")

	for _, p := range []string{chainA, chainB, keyA, keyB} {
		mustExist(t, p)
	}

	// Verify each chain independently — tampering with one must not
	// invalidate the other.
	keyABytes := readKey(t, keyA)
	keyBBytes := readKey(t, keyB)

	if r, err := audit.Verify(chainA, keyABytes); err != nil {
		t.Fatalf("verify chainA: %v", err)
	} else if !r.Valid {
		t.Fatalf("chainA invalid: %+v", r.FirstFailure)
	}
	if r, err := audit.Verify(chainB, keyBBytes); err != nil {
		t.Fatalf("verify chainB: %v", err)
	} else if !r.Valid {
		t.Fatalf("chainB invalid: %+v", r.FirstFailure)
	}

	// Cross-key verification must fail: each key authenticates only its
	// own engagement's chain.
	if r, err := audit.Verify(chainA, keyBBytes); err == nil && r.Valid {
		t.Fatal("verify chainA with keyB should not succeed")
	}
	if r, err := audit.Verify(chainB, keyABytes); err == nil && r.Valid {
		t.Fatal("verify chainB with keyA should not succeed")
	}
}

// TestAppendAudit_NilRegistryNoOp is the back-compat property: a Server
// constructed without a Registry simply skips audit (used by tests that
// don't need audit).
func TestAppendAudit_NilRegistryNoOp(t *testing.T) {
	srv := &Server{}
	if err := srv.appendAudit("ENG", audit.Entry{Kind: audit.KindStateTransition}); err != nil {
		t.Fatalf("expected nil-registry to be a no-op, got %v", err)
	}
}
