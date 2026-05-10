package cleanup

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVerifyImplantNoCallback_NoMatchingSession_Verifies(t *testing.T) {
	lister := &FixedSessionLister{
		Sessions: []SliverSession{
			{ID: "abc", Name: "other-implant", Hostname: "other-host", LastCheckin: time.Now()},
		},
	}
	if err := VerifyImplantNoCallback(context.Background(), lister, "auspex-inv-1", 0); err != nil {
		t.Errorf("expected verification when no session matches: %v", err)
	}
}

func TestVerifyImplantNoCallback_DeadSession_Verifies(t *testing.T) {
	lister := &FixedSessionLister{
		Sessions: []SliverSession{
			{ID: "x", Name: "auspex-inv-1", IsDead: true, LastCheckin: time.Now()},
		},
	}
	if err := VerifyImplantNoCallback(context.Background(), lister, "auspex-inv-1", 0); err != nil {
		t.Errorf("expected verification when session is dead: %v", err)
	}
}

func TestVerifyImplantNoCallback_StaleCheckin_Verifies(t *testing.T) {
	lister := &FixedSessionLister{
		Sessions: []SliverSession{
			{ID: "x", Name: "auspex-inv-1", LastCheckin: time.Now().Add(-2 * time.Hour)},
		},
	}
	if err := VerifyImplantNoCallback(context.Background(), lister, "auspex-inv-1", 0); err != nil {
		t.Errorf("expected verification for stale check-in: %v", err)
	}
}

func TestVerifyImplantNoCallback_ActiveSession_Refuses(t *testing.T) {
	lister := &FixedSessionLister{
		Sessions: []SliverSession{
			{ID: "x", Name: "auspex-inv-1", LastCheckin: time.Now()},
		},
	}
	err := VerifyImplantNoCallback(context.Background(), lister, "auspex-inv-1", 0)
	if err == nil {
		t.Fatal("expected refusal on active session")
	}
	if !strings.Contains(err.Error(), "still active") {
		t.Errorf("error should mention activity: %v", err)
	}
}

func TestVerifyImplantNoCallback_MatchByID(t *testing.T) {
	lister := &FixedSessionLister{
		Sessions: []SliverSession{
			{ID: "session-12345", Name: "name-only", Hostname: "host", LastCheckin: time.Now()},
		},
	}
	// ScopeHandle = session ID matches.
	if err := VerifyImplantNoCallback(context.Background(), lister, "session-12345", 0); err == nil {
		t.Errorf("expected refusal — session is active and ID matches")
	}
}

func TestVerifyImplantNoCallback_ListerError_Propagates(t *testing.T) {
	lister := &FixedSessionLister{Err: errors.New("rpc unavailable")}
	err := VerifyImplantNoCallback(context.Background(), lister, "x", 0)
	if err == nil || !strings.Contains(err.Error(), "list sessions") {
		t.Errorf("expected list-sessions error wrapping, got %v", err)
	}
}

func TestParseSliverSessions_BothFormsHandled(t *testing.T) {
	arr := []byte(`[
		{"id":"a","name":"impl-a","hostname":"h1","is_dead":false,"last_checkin":"2026-05-17T12:00:00Z"},
		{"id":"b","name":"impl-b","hostname":"h2","is_dead":true,"last_checkin":"2026-05-17T11:00:00Z"}
	]`)
	got, err := parseSliverSessions(arr)
	if err != nil {
		t.Fatalf("array parse: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("array form: got %d, want 2", len(got))
	}

	lines := []byte(`{"id":"a","name":"impl-a","hostname":"h1","last_checkin":"2026-05-17T12:00:00Z"}` + "\n" +
		`{"id":"b","name":"impl-b","hostname":"h2","is_dead":true,"last_checkin":"2026-05-17T11:00:00Z"}` + "\n")
	got, err = parseSliverSessions(lines)
	if err != nil {
		t.Fatalf("line parse: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("line form: got %d, want 2", len(got))
	}
}

func TestVerifierRegistry_RegisterAndLookup(t *testing.T) {
	reg := NewVerifierRegistry()

	called := false
	if err := reg.Register("test_predicate", func(_ context.Context, _ *Record) error {
		called = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rec := &Record{VerificationPredicate: "test_predicate"}
	if err := reg.Verify(context.Background(), rec); err != nil {
		t.Errorf("expected nil error from verifier: %v", err)
	}
	if !called {
		t.Error("verifier was not called")
	}

	// Unknown predicate is a no-op (nil error).
	rec2 := &Record{VerificationPredicate: "no_such_predicate"}
	if err := reg.Verify(context.Background(), rec2); err != nil {
		t.Errorf("expected nil for unknown predicate, got %v", err)
	}

	// Re-registration is rejected.
	if err := reg.Register("test_predicate", func(_ context.Context, _ *Record) error { return nil }); err == nil {
		t.Error("expected error on duplicate registration")
	}
}

func TestVerifierRegistry_RegisterImplantNoCallback(t *testing.T) {
	reg := NewVerifierRegistry()
	lister := &FixedSessionLister{} // empty session list = always verifies
	if err := reg.RegisterImplantNoCallback(lister, time.Minute); err != nil {
		t.Fatal(err)
	}
	rec := &Record{
		VerificationPredicate: ImplantNoCallbackPredicate,
		ScopeHandle:           "auspex-inv-1",
	}
	if err := reg.Verify(context.Background(), rec); err != nil {
		t.Errorf("expected verification with empty session list: %v", err)
	}
}
