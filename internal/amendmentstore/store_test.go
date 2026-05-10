package amendmentstore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	dir := t.TempDir()
	s, err := OpenSQLite(filepath.Join(dir, "amend.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestSQLiteStore_CreateGetList(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	if err := s.Create(ctx, Record{
		AmendmentID:  "amd-001",
		EngagementID: "eng-1",
		Shape:        "expansion",
		ProposedBy:   "user-jmorgan",
		ProposedAt:   now,
		Reason:       "first",
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := s.Create(ctx, Record{
		AmendmentID:  "amd-002",
		EngagementID: "eng-1",
		Shape:        "roe",
		ProposedBy:   "user-jmorgan",
		ProposedAt:   now.Add(time.Minute),
		Reason:       "second",
	}); err != nil {
		t.Fatalf("Create 2: %v", err)
	}

	got, err := s.Get(ctx, "amd-001")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Reason != "first" || got.State != StateProposed {
		t.Errorf("Get unexpected: %+v", got)
	}

	rs, err := s.ListByEngagement(ctx, "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 {
		t.Fatalf("List: got %d, want 2", len(rs))
	}
	// Ordered by proposed_at ascending.
	if rs[0].AmendmentID != "amd-001" || rs[1].AmendmentID != "amd-002" {
		t.Errorf("List ordering wrong: %v", []string{rs[0].AmendmentID, rs[1].AmendmentID})
	}
}

func TestSQLiteStore_DuplicateRejected(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	r := Record{
		AmendmentID:  "amd-dup",
		EngagementID: "eng-1",
		Shape:        "expansion",
		ProposedBy:   "u",
	}
	if err := s.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, r); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("expected ErrAlreadyExists, got %v", err)
	}
}

func TestSQLiteStore_LifecycleTransitions(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	if err := s.Create(ctx, Record{
		AmendmentID:  "amd-life",
		EngagementID: "eng-1",
		Shape:        "expansion",
		ProposedBy:   "u",
	}); err != nil {
		t.Fatal(err)
	}

	// proposed → signed via UpdateSignature
	if err := s.UpdateSignature(ctx, "amd-life", "ao-jdoe",
		time.Now().UTC(), "yaml: signed"); err != nil {
		t.Fatalf("UpdateSignature: %v", err)
	}
	got, _ := s.Get(ctx, "amd-life")
	if got.State != StateSigned {
		t.Errorf("State after sign = %s, want signed", got.State)
	}
	if got.SignedBy != "ao-jdoe" {
		t.Errorf("SignedBy = %s, want ao-jdoe", got.SignedBy)
	}

	// signed → applied via MarkApplied
	if err := s.MarkApplied(ctx, "amd-life", time.Time{}); err != nil {
		t.Fatalf("MarkApplied: %v", err)
	}
	got, _ = s.Get(ctx, "amd-life")
	if got.State != StateApplied {
		t.Errorf("State after apply = %s, want applied", got.State)
	}
	if got.AppliedAt.IsZero() {
		t.Error("AppliedAt should be populated")
	}

	// Update on missing id returns ErrNotFound.
	if err := s.UpdateState(ctx, "no-such-id", StateWithdrawn); !errors.Is(err, ErrNotFound) {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
}
