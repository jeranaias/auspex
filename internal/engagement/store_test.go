package engagement

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/thornveil-ai/auspex/internal/audit"
)

func tempStore(t *testing.T) *SQLiteStore {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenSQLite(filepath.Join(dir, "store.db"), nil)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func tempStoreWithAudit(t *testing.T) (*SQLiteStore, string) {
	t.Helper()
	dir := t.TempDir()
	chainPath := filepath.Join(dir, "chain.jsonl")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	w, err := audit.NewWriter(chainPath, key)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenSQLite(filepath.Join(dir, "store.db"), audit.NewSharedRegistry(w))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, chainPath
}

func validEngagement() Engagement {
	return Engagement{
		ID:              "eng-2026-0517-test",
		PolicyHash:      "sha256:fake",
		PolicySignature: "ed25519:fake",
		PolicySignedBy:  "user-jmorgan",
		PolicyVersion:   1,
	}
}

func TestStore_CreateAndGet(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()

	if err := store.Create(ctx, validEngagement()); err != nil {
		t.Fatalf("Create: %v", err)
	}

	got, err := store.Get(ctx, "eng-2026-0517-test")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateDraft {
		t.Errorf("State: got %s, want draft", got.State)
	}
	if got.PolicySignedBy != "user-jmorgan" {
		t.Errorf("PolicySignedBy: got %q", got.PolicySignedBy)
	}
}

func TestStore_DuplicateRejected(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()

	_ = store.Create(ctx, validEngagement())
	err := store.Create(ctx, validEngagement())
	if !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("expected ErrAlreadyExists, got %v", err)
	}
}

func TestStore_GetNotFound(t *testing.T) {
	store := tempStore(t)
	_, err := store.Get(context.Background(), "nonexistent")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestTransition_DraftToAuthorizedRequiresSignature(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()

	eng := validEngagement()
	eng.PolicySignature = ""
	_ = store.Create(ctx, eng)

	_, err := store.Transition(ctx, Transition{
		EngagementID: eng.ID,
		To:           StateAuthorized,
		Actor:        "user-jdoe",
	})
	if !errors.Is(err, ErrPreconditionFail) {
		t.Errorf("expected ErrPreconditionFail without signature, got %v", err)
	}
}

func TestTransition_LegalPath(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()
	_ = store.Create(ctx, validEngagement())

	tests := []struct {
		name   string
		to     State
		reason string
	}{
		{"draft → authorized", StateAuthorized, ""},
		{"authorized → active", StateActive, ""},
		{"active → paused", StatePaused, "blue team detection"},
		{"paused → active", StateActive, ""},
		{"active → closed", StateClosed, "engagement complete"},
		{"closed → archived", StateArchived, "retention reached"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eng, err := store.Transition(ctx, Transition{
				EngagementID: "eng-2026-0517-test",
				To:           tt.to,
				Actor:        "user-jdoe",
				Reason:       tt.reason,
			})
			if err != nil {
				t.Fatalf("Transition: %v", err)
			}
			if eng.State != tt.to {
				t.Errorf("State: got %s, want %s", eng.State, tt.to)
			}
		})
	}
}

func TestTransition_IllegalRefused(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()
	_ = store.Create(ctx, validEngagement())

	// draft → active (skip authorized) is illegal
	_, err := store.Transition(ctx, Transition{
		EngagementID: "eng-2026-0517-test",
		To:           StateActive,
		Actor:        "user-jdoe",
	})
	if !errors.Is(err, ErrInvalidTransition) {
		t.Errorf("expected ErrInvalidTransition, got %v", err)
	}
}

func TestTransition_ArchivedTerminal(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()
	_ = store.Create(ctx, validEngagement())

	// Walk all the way to archived
	_, _ = store.Transition(ctx, Transition{EngagementID: "eng-2026-0517-test", To: StateAuthorized, Actor: "u"})
	_, _ = store.Transition(ctx, Transition{EngagementID: "eng-2026-0517-test", To: StateActive, Actor: "u"})
	_, _ = store.Transition(ctx, Transition{EngagementID: "eng-2026-0517-test", To: StateClosed, Actor: "u", Reason: "done"})
	_, _ = store.Transition(ctx, Transition{EngagementID: "eng-2026-0517-test", To: StateArchived, Actor: "u"})

	// archived has no transitions
	_, err := store.Transition(ctx, Transition{
		EngagementID: "eng-2026-0517-test",
		To:           StateActive,
		Actor:        "u",
	})
	if !errors.Is(err, ErrTerminalState) {
		t.Errorf("expected ErrTerminalState, got %v", err)
	}
}

func TestTransition_RequiresActor(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()
	_ = store.Create(ctx, validEngagement())

	_, err := store.Transition(ctx, Transition{
		EngagementID: "eng-2026-0517-test",
		To:           StateAuthorized,
		Actor:        "",
	})
	if !errors.Is(err, ErrPreconditionFail) {
		t.Errorf("expected ErrPreconditionFail without actor, got %v", err)
	}
}

func TestTransition_AuditEntryWritten(t *testing.T) {
	store, chainPath := tempStoreWithAudit(t)
	ctx := context.Background()
	_ = store.Create(ctx, validEngagement())

	_, err := store.Transition(ctx, Transition{
		EngagementID: "eng-2026-0517-test",
		To:           StateAuthorized,
		Actor:        "user-jdoe",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify the audit chain has one entry now
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	res, err := audit.Verify(chainPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.EntryCount != 1 {
		t.Errorf("expected 1 valid audit entry, got valid=%v count=%d", res.Valid, res.EntryCount)
	}
}

func TestStore_List(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()

	for i, id := range []string{"eng-2026-0517-a", "eng-2026-0517-b", "eng-2026-0517-c"} {
		eng := validEngagement()
		eng.ID = id
		_ = i
		if err := store.Create(ctx, eng); err != nil {
			t.Fatal(err)
		}
	}

	engs, err := store.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(engs) != 3 {
		t.Errorf("List length: got %d, want 3", len(engs))
	}
}

func TestTransition_ConcurrentSerialized(t *testing.T) {
	store := tempStore(t)
	ctx := context.Background()
	_ = store.Create(ctx, validEngagement())

	// Move to active for a state with multiple legal exits
	_, _ = store.Transition(ctx, Transition{EngagementID: "eng-2026-0517-test", To: StateAuthorized, Actor: "u"})
	_, _ = store.Transition(ctx, Transition{EngagementID: "eng-2026-0517-test", To: StateActive, Actor: "u"})

	// Race two transitions: pause and close. Exactly one should win;
	// the other should fail with ErrInvalidTransition (target was paused/closed).
	var wg sync.WaitGroup
	results := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := store.Transition(ctx, Transition{
			EngagementID: "eng-2026-0517-test",
			To:           StatePaused,
			Actor:        "u",
			Reason:       "race A",
		})
		results[0] = err
	}()
	go func() {
		defer wg.Done()
		_, err := store.Transition(ctx, Transition{
			EngagementID: "eng-2026-0517-test",
			To:           StateClosed,
			Actor:        "u",
			Reason:       "race B",
		})
		results[1] = err
	}()
	wg.Wait()

	// One succeeded. Both might succeed if pause happens first; but
	// exactly one must hold the engagement at any moment.
	successCount := 0
	for _, e := range results {
		if e == nil {
			successCount++
		}
	}
	if successCount == 0 {
		t.Errorf("expected at least one transition to succeed; both errored: %v", results)
	}

	got, _ := store.Get(ctx, "eng-2026-0517-test")
	// Final state must be one of paused or closed
	if got.State != StatePaused && got.State != StateClosed {
		t.Errorf("unexpected final state: %s", got.State)
	}
}
