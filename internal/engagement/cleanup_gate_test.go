package engagement

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/thornveil-ai/auspex/internal/cleanup"
)

func storeWithCleanup(t *testing.T) (*SQLiteStore, *cleanup.SQLiteStore) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "store.db")

	es, err := OpenSQLite(dbPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = es.Close() })

	cs, err := cleanup.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })

	es.SetCleanupStore(cs)
	return es, cs
}

func TestCloseRefusedWithPendingCleanup(t *testing.T) {
	es, cs := storeWithCleanup(t)
	ctx := context.Background()

	if err := es.Create(ctx, Engagement{
		ID:              "eng-2026-0517-test",
		PolicySignature: "ed25519:test",
		PolicyHash:      "sha256:test",
	}); err != nil {
		t.Fatal(err)
	}

	for _, to := range []State{StateAuthorized, StateActive} {
		if _, err := es.Transition(ctx, Transition{
			EngagementID: "eng-2026-0517-test",
			To:           to,
			Actor:        "user-jdoe",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Add a pending cleanup record
	rec := cleanup.Record{
		EngagementID: "eng-2026-0517-test",
		Kind:         cleanup.KindImplant,
		ScopeHandle:  "host:10.10.0.42",
	}
	if err := cs.Create(ctx, &rec); err != nil {
		t.Fatal(err)
	}

	// Close should refuse
	_, err := es.Transition(ctx, Transition{
		EngagementID: "eng-2026-0517-test",
		To:           StateClosed,
		Actor:        "user-jdoe",
		Reason:       "complete",
	})
	if !errors.Is(err, ErrCleanupPending) {
		t.Errorf("expected ErrCleanupPending, got %v", err)
	}
}

func TestCloseAllowedAfterCleanupResolved(t *testing.T) {
	es, cs := storeWithCleanup(t)
	ctx := context.Background()

	if err := es.Create(ctx, Engagement{
		ID:              "eng-2026-0517-test",
		PolicySignature: "ed25519:test",
		PolicyHash:      "sha256:test",
	}); err != nil {
		t.Fatal(err)
	}
	for _, to := range []State{StateAuthorized, StateActive} {
		_, _ = es.Transition(ctx, Transition{
			EngagementID: "eng-2026-0517-test",
			To:           to,
			Actor:        "user-jdoe",
		})
	}

	// Add and resolve cleanup
	r := cleanup.Record{
		EngagementID: "eng-2026-0517-test",
		Kind:         cleanup.KindImplant,
	}
	_ = cs.Create(ctx, &r)

	pending, _ := cs.PendingForEngagement(ctx, "eng-2026-0517-test")
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending, got %d", len(pending))
	}
	_ = cs.MarkVerified(ctx, pending[0].ID, "user-jdoe", "implant retired")

	// Close should now succeed
	got, err := es.Transition(ctx, Transition{
		EngagementID: "eng-2026-0517-test",
		To:           StateClosed,
		Actor:        "user-jdoe",
		Reason:       "complete",
	})
	if err != nil {
		t.Fatalf("Close after cleanup resolved: %v", err)
	}
	if got.State != StateClosed {
		t.Errorf("State: got %s, want closed", got.State)
	}
}

func TestCloseAllowedWhenCleanupTransferred(t *testing.T) {
	es, cs := storeWithCleanup(t)
	ctx := context.Background()

	_ = es.Create(ctx, Engagement{
		ID:              "eng-2026-0517-test",
		PolicySignature: "ed25519:test",
		PolicyHash:      "sha256:test",
	})
	for _, to := range []State{StateAuthorized, StateActive} {
		_, _ = es.Transition(ctx, Transition{
			EngagementID: "eng-2026-0517-test",
			To:           to,
			Actor:        "user-jdoe",
		})
	}
	rec := cleanup.Record{
		EngagementID: "eng-2026-0517-test",
		Kind:         cleanup.KindCredential,
	}
	_ = cs.Create(ctx, &rec)
	pending, _ := cs.PendingForEngagement(ctx, "eng-2026-0517-test")
	_ = cs.MarkTransferred(ctx, pending[0].ID, "user-jdoe", "customer rotation confirmed")

	_, err := es.Transition(ctx, Transition{
		EngagementID: "eng-2026-0517-test",
		To:           StateClosed,
		Actor:        "user-jdoe",
		Reason:       "complete",
	})
	if err != nil {
		t.Errorf("transferred should also unblock close: %v", err)
	}
}

func TestCloseUnaffectedWhenCleanupStoreNil(t *testing.T) {
	// Without SetCleanupStore, behavior is unchanged (backwards compat).
	dir := t.TempDir()
	es, _ := OpenSQLite(filepath.Join(dir, "store.db"), nil)
	defer es.Close() //nolint:errcheck

	ctx := context.Background()
	_ = es.Create(ctx, Engagement{
		ID:              "eng-test",
		PolicySignature: "ed25519:test",
		PolicyHash:      "sha256:test",
	})
	for _, to := range []State{StateAuthorized, StateActive, StateClosed} {
		_, err := es.Transition(ctx, Transition{
			EngagementID: "eng-test",
			To:           to,
			Actor:        "user-jdoe",
			Reason:       "complete",
		})
		if err != nil {
			t.Fatalf("transition to %s: %v", to, err)
		}
	}
}
