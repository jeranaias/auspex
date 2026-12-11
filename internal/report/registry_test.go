package report

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/engagement"
)

// TestBuild_RegistryIsolatesEngagements creates two engagements via a
// DiskRegistry, appends distinct audit entries to each, and confirms
// each engagement's report sees only its own activity. This is the
// federal-defensibility property that motivated PR 1.1 — a verifier
// reasoning about engagement A must not be influenced by engagement B's
// chain. Reports are the operator's window into that property.
func TestBuild_RegistryIsolatesEngagements(t *testing.T) {
	dir := t.TempDir()
	chainRoot := filepath.Join(dir, "chains")
	keyDir := filepath.Join(dir, "keys")
	storePath := filepath.Join(dir, "store.db")

	reg, err := audit.NewDiskRegistry(chainRoot, keyDir)
	if err != nil {
		t.Fatalf("NewDiskRegistry: %v", err)
	}
	defer reg.Close()

	store, err := engagement.OpenSQLite(storePath, reg)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer store.Close() //nolint:errcheck

	ctx := context.Background()
	for _, id := range []string{"eng-A", "eng-B"} {
		if err := store.Create(ctx, engagement.Engagement{
			ID:              id,
			PolicyHash:      "sha256:test",
			PolicySignature: "ed25519:test",
			PolicySignedBy:  "user-jmorgan",
			PolicyVersion:   1,
		}); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
		if _, err := store.Transition(ctx, engagement.Transition{
			EngagementID: id,
			To:           engagement.StateAuthorized,
			Actor:        "user-jmorgan",
		}); err != nil {
			t.Fatalf("transition %s: %v", id, err)
		}
	}

	// Engagement A gets two extra entries (a refusal + an allow);
	// engagement B has only its state transition. The report counts
	// must reflect this asymmetry.
	wA, err := reg.For("eng-A")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wA.Append(audit.Entry{
		EngagementID: "eng-A",
		Kind:         audit.KindCheckResult,
		Stage:        audit.StageAdmission,
		Check:        "OOSAddressCheck",
		Outcome:      audit.OutcomeRefuse,
		Detail:       map[string]any{"target": "10.10.0.1"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := wA.Append(audit.Entry{
		EngagementID: "eng-A",
		Kind:         audit.KindCheckResult,
		Stage:        audit.StageAdmission,
		Check:        "OOSAddressCheck",
		Outcome:      audit.OutcomeAllow,
	}); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"eng-A", "eng-B"} {
		rep, err := Build(ctx, id, BuildOptions{
			Store:         store,
			AuditRegistry: reg,
		})
		if err != nil {
			t.Fatalf("Build %s: %v", id, err)
		}
		if !rep.AuditChain.Verified {
			t.Errorf("%s chain not verified: %s", id, rep.AuditChain.VerifyDetail)
		}
		if id == "eng-A" {
			if rep.AuditChain.EntryCount != 3 {
				t.Errorf("eng-A entries = %d, want 3", rep.AuditChain.EntryCount)
			}
			if rep.GateActivity.RefuseCount != 1 || rep.GateActivity.AllowCount != 1 {
				t.Errorf("eng-A gate activity refuses=%d allows=%d, want 1/1",
					rep.GateActivity.RefuseCount, rep.GateActivity.AllowCount)
			}
		} else {
			if rep.AuditChain.EntryCount != 1 {
				t.Errorf("eng-B entries = %d, want 1", rep.AuditChain.EntryCount)
			}
			if rep.GateActivity.TotalDecisions != 0 {
				t.Errorf("eng-B should have no gate decisions, got %d",
					rep.GateActivity.TotalDecisions)
			}
		}
		if len(rep.StateTimeline) != 1 {
			t.Errorf("%s state timeline = %d, want 1", id, len(rep.StateTimeline))
		}
	}
}
