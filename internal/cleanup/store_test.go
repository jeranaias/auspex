package cleanup

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func tempStore(t *testing.T) *SQLiteStore {
	t.Helper()
	dir := t.TempDir()
	s, err := OpenSQLite(filepath.Join(dir, "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func validRecord() Record {
	return Record{
		EngagementID:          "eng-2026-0517-test",
		Kind:                  KindImplant,
		ScopeHandle:           "host:10.10.0.42",
		ProducedByInvocation:  "inv-test-1",
		CleanupMethod:         "sliver_implant_retire",
		VerificationPredicate: "implant_no_callback",
	}
}

func TestStore_CreateAndGet(t *testing.T) {
	s := tempStore(t)
	r := validRecord()
	if err := s.Create(context.Background(), &r); err != nil {
		t.Fatal(err)
	}
	if r.ID == "" {
		t.Fatal("Create should populate ID when empty")
	}

	got, err := s.Get(context.Background(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != KindImplant {
		t.Errorf("Kind: got %s, want implant", got.Kind)
	}
	if got.Status != StatusPending {
		t.Errorf("Status: got %s, want pending", got.Status)
	}
	if len(got.RequiredFor) == 0 || got.RequiredFor[0] != TriggerEngagementClose {
		t.Errorf("RequiredFor: got %v, want [engagement_close]", got.RequiredFor)
	}
}

func TestStore_GetNotFound(t *testing.T) {
	s := tempStore(t)
	_, err := s.Get(context.Background(), "nonexistent")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}

func TestStore_PendingForEngagement(t *testing.T) {
	s := tempStore(t)
	for i := 0; i < 3; i++ {
		r := validRecord()
		_ = s.Create(context.Background(), &r)
	}
	// Different engagement
	other := validRecord()
	other.EngagementID = "eng-other"
	_ = s.Create(context.Background(), &other)

	pending, err := s.PendingForEngagement(context.Background(), "eng-2026-0517-test")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 3 {
		t.Errorf("PendingForEngagement: got %d, want 3", len(pending))
	}
}

func TestStore_PendingForTrigger(t *testing.T) {
	s := tempStore(t)

	// Two records: one with default RequiredFor (engagement_close), one with both.
	a := validRecord()
	_ = s.Create(context.Background(), &a)

	b := validRecord()
	b.RequiredFor = []Trigger{TriggerScopeContraction}
	_ = s.Create(context.Background(), &b)

	closingPending, _ := s.PendingForTrigger(context.Background(), "eng-2026-0517-test", TriggerEngagementClose)
	if len(closingPending) != 1 {
		t.Errorf("close-trigger pending: got %d, want 1", len(closingPending))
	}

	contractionPending, _ := s.PendingForTrigger(context.Background(), "eng-2026-0517-test", TriggerScopeContraction)
	if len(contractionPending) != 1 {
		t.Errorf("contraction-trigger pending: got %d, want 1", len(contractionPending))
	}
}

func TestStore_MarkVerified(t *testing.T) {
	s := tempStore(t)
	r := validRecord()
	_ = s.Create(context.Background(), &r)

	if err := s.MarkVerified(context.Background(), r.ID, "user-jdoe", "implant retired; 24h no callback"); err != nil {
		t.Fatal(err)
	}

	got, _ := s.Get(context.Background(), r.ID)
	if got.Status != StatusVerified {
		t.Errorf("Status: got %s, want verified", got.Status)
	}
	if got.ResolvedBy != "user-jdoe" {
		t.Errorf("ResolvedBy: got %s", got.ResolvedBy)
	}
	if got.ResolvedAt.IsZero() {
		t.Error("ResolvedAt not populated")
	}
}

func TestStore_MarkTransferred(t *testing.T) {
	s := tempStore(t)
	r := validRecord()
	r.Kind = KindCredential
	_ = s.Create(context.Background(), &r)

	err := s.MarkTransferred(context.Background(), r.ID, "user-jdoe",
		"Acme confirmed credential rotation 2026-05-25 per ticket #1234")
	if err != nil {
		t.Fatal(err)
	}

	got, _ := s.Get(context.Background(), r.ID)
	if got.Status != StatusTransferred {
		t.Errorf("Status: got %s, want transferred", got.Status)
	}
}

func TestStore_AlreadyResolvedRefused(t *testing.T) {
	s := tempStore(t)
	r := validRecord()
	_ = s.Create(context.Background(), &r)
	_ = s.MarkVerified(context.Background(), r.ID, "user-jdoe", "")

	err := s.MarkVerified(context.Background(), r.ID, "user-jdoe", "")
	if !errors.Is(err, ErrAlreadyResolved) {
		t.Errorf("expected ErrAlreadyResolved, got %v", err)
	}
}

func TestStore_RequireActor(t *testing.T) {
	s := tempStore(t)
	r := validRecord()
	_ = s.Create(context.Background(), &r)
	if err := s.MarkVerified(context.Background(), r.ID, "", ""); err == nil {
		t.Error("expected error without actor")
	}
}

func TestStore_PendingExcludesResolved(t *testing.T) {
	s := tempStore(t)
	a := validRecord()
	_ = s.Create(context.Background(), &a)
	b := validRecord()
	_ = s.Create(context.Background(), &b)

	_ = s.MarkVerified(context.Background(), a.ID, "user-jdoe", "")

	pending, _ := s.PendingForEngagement(context.Background(), "eng-2026-0517-test")
	if len(pending) != 1 {
		t.Errorf("pending after one verified: got %d, want 1", len(pending))
	}
}

func TestStatus_IsResolved(t *testing.T) {
	cases := map[Status]bool{
		StatusPending:     false,
		StatusVerified:    true,
		StatusTransferred: true,
	}
	for s, want := range cases {
		if got := s.IsResolved(); got != want {
			t.Errorf("%s.IsResolved(): got %v, want %v", s, got, want)
		}
	}
}

func TestRecord_IsRequiredAt_DefaultsToEngagementClose(t *testing.T) {
	r := Record{}
	if !r.IsRequiredAt(TriggerEngagementClose) {
		t.Error("default should require engagement_close")
	}
	if r.IsRequiredAt(TriggerScopeContraction) {
		t.Error("default should NOT require contraction")
	}
}
