package engagement

import (
	"context"
	"errors"
	"testing"
	"time"
)

// authorizeAndActivate walks the new engagement to active. Used by
// every amendment test.
func authorizeAndActivate(t *testing.T, store *SQLiteStore, id string) {
	t.Helper()
	ctx := context.Background()
	if _, err := store.Transition(ctx, Transition{
		EngagementID: id,
		To:           StateAuthorized,
		Actor:        "user-jdoe",
	}); err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if _, err := store.Transition(ctx, Transition{
		EngagementID: id,
		To:           StateActive,
		Actor:        "user-jdoe",
	}); err != nil {
		t.Fatalf("activate: %v", err)
	}
}

func TestTransition_ActiveToAmendmentPending(t *testing.T) {
	store, _ := tempStoreWithAudit(t)
	id := "eng-amend-1"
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

	updated, err := store.Transition(context.Background(), Transition{
		EngagementID: id,
		To:           StateAmendmentPending,
		Actor:        "user-jmorgan",
		AmendmentID:  "amd-001",
		Reason:       "Customer expanded scope mid-engagement",
		At:           time.Now(),
	})
	if err != nil {
		t.Fatalf("amendment_pending: %v", err)
	}
	if updated.State != StateAmendmentPending {
		t.Fatalf("State = %s, want amendment_pending", updated.State)
	}
	if updated.PendingAmendmentID != "amd-001" {
		t.Errorf("PendingAmendmentID = %q, want amd-001", updated.PendingAmendmentID)
	}
}

func TestTransition_AmendmentPendingRequiresAmendmentID(t *testing.T) {
	store, _ := tempStoreWithAudit(t)
	id := "eng-amend-2"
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

	_, err := store.Transition(context.Background(), Transition{
		EngagementID: id,
		To:           StateAmendmentPending,
		Actor:        "user-jmorgan",
		// AmendmentID intentionally empty
	})
	if !errors.Is(err, ErrPreconditionFail) {
		t.Fatalf("expected ErrPreconditionFail without amendment_id, got %v", err)
	}
}

func TestTransition_AmendmentPendingResolvesActiveOrContraction(t *testing.T) {
	for _, dst := range []State{StateActive, StateContractionPending, StateClosed} {
		t.Run(string(dst), func(t *testing.T) {
			store, _ := tempStoreWithAudit(t)
			id := "eng-amend-resolve-" + string(dst)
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

			if _, err := store.Transition(context.Background(), Transition{
				EngagementID: id,
				To:           StateAmendmentPending,
				Actor:        "user-jmorgan",
				AmendmentID:  "amd-resolve",
			}); err != nil {
				t.Fatal(err)
			}

			updated, err := store.Transition(context.Background(), Transition{
				EngagementID: id,
				To:           dst,
				Actor:        "user-jmorgan",
				Reason:       "amendment resolved",
			})
			if err != nil {
				t.Fatalf("transition to %s: %v", dst, err)
			}
			if updated.PendingAmendmentID != "" {
				t.Errorf("PendingAmendmentID should be cleared on transition to %s, got %q",
					dst, updated.PendingAmendmentID)
			}
		})
	}
}

func TestTransition_NonActiveCantEnterAmendmentPending(t *testing.T) {
	store, _ := tempStoreWithAudit(t)
	id := "eng-amend-illegal"
	if err := store.Create(context.Background(), Engagement{
		ID:              id,
		PolicyHash:      "sha256:test",
		PolicySignature: "ed25519:test",
		PolicySignedBy:  "user-jmorgan",
		PolicyVersion:   1,
	}); err != nil {
		t.Fatal(err)
	}

	// engagement is in draft — cannot go straight to amendment_pending
	_, err := store.Transition(context.Background(), Transition{
		EngagementID: id,
		To:           StateAmendmentPending,
		Actor:        "user-jmorgan",
		AmendmentID:  "amd-001",
	})
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition from draft → amendment_pending, got %v", err)
	}
}
