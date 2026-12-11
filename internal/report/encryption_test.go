package report

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/evidence"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// TestBuild_DecryptsEncryptedBundle proves the end-to-end loop:
// (a) DiskKeyRegistry mints an evidence key for an engagement,
// (b) wrapper writes findings under that key (encrypted at rest),
// (c) report.Build, given the same registry, decrypts and surfaces
//
//	the findings.
//
// Failure mode that motivated this test: an encrypted bundle without
// a registry should still produce a manifest summary, but findings
// must be empty (we can't read encrypted findings without the key).
// The two halves of the test enforce both polarities.
func TestBuild_DecryptsEncryptedBundle(t *testing.T) {
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "evidence-keys")
	storePath := filepath.Join(dir, "store.db")
	evidenceRoot := filepath.Join(dir, "evidence")

	keys, err := evidence.NewDiskKeyRegistry(keyDir)
	if err != nil {
		t.Fatalf("NewDiskKeyRegistry: %v", err)
	}
	keyRef, err := keys.Generate("eng-enc-1")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	keyBytes, err := keys.Resolve(keyRef)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	// Audit registry: per-engagement layout in the same temp tree.
	chainRoot := filepath.Join(dir, "chains")
	keyDirAudit := filepath.Join(dir, "audit-keys")
	auditReg, err := audit.NewDiskRegistry(chainRoot, keyDirAudit)
	if err != nil {
		t.Fatal(err)
	}
	defer auditReg.Close()

	store, err := engagement.OpenSQLite(storePath, auditReg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close() //nolint:errcheck

	ctx := context.Background()
	if err := store.Create(ctx, engagement.Engagement{
		ID:              "eng-enc-1",
		PolicyHash:      "sha256:test",
		PolicySignature: "ed25519:test",
		PolicySignedBy:  "user-jmorgan",
		PolicyVersion:   1,
		EvidenceKeyRef:  keyRef,
	}); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	if _, err := store.Transition(ctx, engagement.Transition{
		EngagementID: "eng-enc-1",
		To:           engagement.StateAuthorized,
		Actor:        "user-jmorgan",
	}); err != nil {
		t.Fatalf("authorize: %v", err)
	}

	// Wrapper writes encrypted bundle.
	invDir := filepath.Join(evidenceRoot, "eng-enc-1", "inv-001")
	w := wrapper.SyntheticReconWrapper{}
	inv := wrapper.Invocation{
		EngagementID:  "eng-enc-1",
		InvocationID:  "inv-001",
		Target:        "acme.example",
		Operator:      "user-jmorgan",
		EvidenceDir:   invDir,
		EncryptionKey: keyBytes,
	}
	out, err := w.Execute(ctx, inv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrapper.WriteEvidence(invDir, inv, out, "synthetic_recon"); err != nil {
		t.Fatal(err)
	}

	// Build with the registry: findings should appear.
	rep, err := Build(ctx, "eng-enc-1", BuildOptions{
		Store:         store,
		AuditRegistry: auditReg,
		EvidenceRoot:  evidenceRoot,
		EvidenceKeys:  keys,
	})
	if err != nil {
		t.Fatalf("Build with key: %v", err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("expected findings after decrypt, got none")
	}
	if len(rep.Invocations) == 0 {
		t.Fatal("expected at least one invocation summary")
	}

	// Build without the registry: encrypted bundle still produces a
	// manifest summary, but findings remain empty.
	repNoKey, err := Build(ctx, "eng-enc-1", BuildOptions{
		Store:         store,
		AuditRegistry: auditReg,
		EvidenceRoot:  evidenceRoot,
	})
	if err != nil {
		t.Fatalf("Build without key: %v", err)
	}
	if len(repNoKey.Findings) != 0 {
		t.Errorf("findings should be empty without key, got %d", len(repNoKey.Findings))
	}
	if len(repNoKey.Invocations) == 0 {
		t.Fatal("invocation summary should still load from manifest without key")
	}
}
