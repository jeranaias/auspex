package engagement

import (
	"context"
	"errors"
	"testing"

	"github.com/thornveil-ai/auspex/internal/cleanup"
)

// TestTransition_CloseRunsCleanupVerifiers confirms that when a
// VerifierRegistry is wired and a pending cleanup record's
// predicate verifies, the close transition succeeds (the verifier
// upgrades the record to verified inline).
func TestTransition_CloseRunsCleanupVerifiers(t *testing.T) {
	store, _ := tempStoreWithAudit(t)
	cs := openCleanupStore(t)
	store.SetCleanupStore(cs)

	// Verifier registry: one predicate that always passes.
	reg := cleanup.NewVerifierRegistry()
	if err := reg.Register("always_clean", func(_ context.Context, _ *cleanup.Record) error {
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store.SetCleanupVerifiers(reg)

	id := "eng-cleanup-verifier"
	if err := store.Create(context.Background(), Engagement{
		ID:              id,
		PolicyHash:      "sha256:test",
		PolicySignature: "ed25519:test",
		PolicySignedBy:  "user-jmorgan",
		PolicyVersion:   1,
	}); err != nil {
		t.Fatal(err)
	}
	authorizeAndActivate(t, store, id)

	// Pending cleanup record with the always_clean predicate.
	if err := cs.Create(context.Background(), &cleanup.Record{
		EngagementID:          id,
		Kind:                  cleanup.KindImplant,
		ScopeHandle:           "test-implant",
		ProducedByInvocation:  "inv-test",
		CleanupMethod:         "delete",
		VerificationPredicate: "always_clean",
		RequiredFor:           []cleanup.Trigger{cleanup.TriggerEngagementClose},
	}); err != nil {
		t.Fatal(err)
	}

	// Close: verifier should fire and upgrade the record before the
	// pending check refuses.
	updated, err := store.Transition(context.Background(), Transition{
		EngagementID: id,
		To:           StateClosed,
		Actor:        "user-jdoe",
		Reason:       "engagement complete",
	})
	if err != nil {
		t.Fatalf("close should succeed once verifier upgrades pending: %v", err)
	}
	if updated.State != StateClosed {
		t.Errorf("State = %s, want closed", updated.State)
	}

	// Confirm the record is verified.
	pending, err := cs.PendingForEngagement(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Errorf("pending after close: %d (verifier should have upgraded all)", len(pending))
	}
}

// TestTransition_CloseRefusesWhenVerifierFails confirms the
// failure path: when the verifier returns an error, the record
// stays pending and close still refuses with ErrCleanupPending.
func TestTransition_CloseRefusesWhenVerifierFails(t *testing.T) {
	store, _ := tempStoreWithAudit(t)
	cs := openCleanupStore(t)
	store.SetCleanupStore(cs)

	reg := cleanup.NewVerifierRegistry()
	if err := reg.Register("always_dirty", func(_ context.Context, _ *cleanup.Record) error {
		return errors.New("artifact still present")
	}); err != nil {
		t.Fatal(err)
	}
	store.SetCleanupVerifiers(reg)

	id := "eng-cleanup-verifier-fail"
	if err := store.Create(context.Background(), Engagement{
		ID:              id,
		PolicyHash:      "sha256:test",
		PolicySignature: "ed25519:test",
		PolicySignedBy:  "user-jmorgan",
		PolicyVersion:   1,
	}); err != nil {
		t.Fatal(err)
	}
	authorizeAndActivate(t, store, id)

	if err := cs.Create(context.Background(), &cleanup.Record{
		EngagementID:          id,
		Kind:                  cleanup.KindImplant,
		ScopeHandle:           "test-implant",
		ProducedByInvocation:  "inv-test",
		CleanupMethod:         "implant_retire",
		VerificationPredicate: "always_dirty",
		RequiredFor:           []cleanup.Trigger{cleanup.TriggerEngagementClose},
	}); err != nil {
		t.Fatal(err)
	}

	_, err := store.Transition(context.Background(), Transition{
		EngagementID: id,
		To:           StateClosed,
		Actor:        "user-jdoe",
		Reason:       "should fail",
	})
	if !errors.Is(err, ErrCleanupPending) {
		t.Fatalf("expected ErrCleanupPending, got %v", err)
	}
}

// openCleanupStore creates a temporary cleanup SQLite store at the
// engagement test's temp dir.
func openCleanupStore(t *testing.T) cleanup.Store {
	t.Helper()
	dir := t.TempDir()
	cs, err := cleanup.OpenSQLite(dir + "/cleanup.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}
