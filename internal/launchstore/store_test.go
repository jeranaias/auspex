package launchstore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "launch.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestCreateGetAndPendingList(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	r := Record{
		RequestID:    "lr-1",
		EngagementID: "eng-1",
		ProposedBy:   "op",
		Goal:         "capture the flag on victim:1337",
		PolicyHash:   "sha256:abc",
	}
	if err := s.Create(ctx, r); err != nil {
		t.Fatalf("create: %v", err)
	}
	// Defaults applied.
	got, err := s.Get(ctx, "lr-1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.State != StatePending {
		t.Errorf("state = %q, want pending", got.State)
	}
	if got.RequiredApprovals != 2 {
		t.Errorf("required approvals = %d, want default 2", got.RequiredApprovals)
	}
	if len(got.Receipts) != 0 || len(got.ApprovedBy) != 0 {
		t.Errorf("new request should have no approvals, got %v / %v", got.Receipts, got.ApprovedBy)
	}

	// Duplicate id rejected.
	if err := s.Create(ctx, r); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("duplicate create err = %v, want ErrAlreadyExists", err)
	}

	pending, err := s.ListPending(ctx)
	if err != nil {
		t.Fatalf("list pending: %v", err)
	}
	if len(pending) != 1 || pending[0].RequestID != "lr-1" {
		t.Errorf("pending = %+v, want [lr-1]", pending)
	}
}

func TestDualControlAdvancesToApproved(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	if err := s.Create(ctx, Record{RequestID: "lr-2", EngagementID: "eng-2", Goal: "g", RequiredApprovals: 2}); err != nil {
		t.Fatalf("create: %v", err)
	}

	// First approval: still pending.
	if err := s.AddApproval(ctx, "lr-2", "alice", "receipt-a"); err != nil {
		t.Fatalf("approval 1: %v", err)
	}
	got, _ := s.Get(ctx, "lr-2")
	if got.State != StatePending {
		t.Errorf("after 1/2 approvals state = %q, want pending", got.State)
	}

	// Same approver can't double-sign.
	if err := s.AddApproval(ctx, "lr-2", "alice", "receipt-a2"); err == nil {
		t.Error("expected error on duplicate approver, got nil")
	}

	// Second distinct approver: advances to approved.
	if err := s.AddApproval(ctx, "lr-2", "bob", "receipt-b"); err != nil {
		t.Fatalf("approval 2: %v", err)
	}
	got, _ = s.Get(ctx, "lr-2")
	if got.State != StateApproved {
		t.Errorf("after 2/2 approvals state = %q, want approved", got.State)
	}
	if len(got.Receipts) != 2 || len(got.ApprovedBy) != 2 {
		t.Errorf("want 2 receipts + 2 approvers, got %d / %d", len(got.Receipts), len(got.ApprovedBy))
	}

	// Can't approve a non-pending request.
	if err := s.AddApproval(ctx, "lr-2", "carol", "receipt-c"); err == nil {
		t.Error("expected error approving an already-approved request, got nil")
	}
}

func TestMarkLaunched(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_ = s.Create(ctx, Record{RequestID: "lr-3", EngagementID: "eng-3", Goal: "g", RequiredApprovals: 1})
	_ = s.AddApproval(ctx, "lr-3", "alice", "r")
	if err := s.MarkLaunched(ctx, "lr-3", time.Time{}); err != nil {
		t.Fatalf("mark launched: %v", err)
	}
	got, _ := s.Get(ctx, "lr-3")
	if got.State != StateLaunched {
		t.Errorf("state = %q, want launched", got.State)
	}
	if got.LaunchedAt.IsZero() {
		t.Error("launched_at not set")
	}
}

func TestWithdrawPending(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	_ = s.Create(ctx, Record{RequestID: "lr-w", EngagementID: "eng-w", Goal: "g"})
	if err := s.UpdateState(ctx, "lr-w", StateWithdrawn); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	got, _ := s.Get(ctx, "lr-w")
	if got.State != StateWithdrawn {
		t.Errorf("state = %q, want withdrawn", got.State)
	}
	// Withdrawn requests are not pending and so don't accept approvals.
	if err := s.AddApproval(ctx, "lr-w", "alice", "r"); err == nil {
		t.Error("expected approval on withdrawn request to fail, got nil")
	}
	// Withdrawn requests drop off the pending queue.
	pending, _ := s.ListPending(ctx)
	for _, p := range pending {
		if p.RequestID == "lr-w" {
			t.Error("withdrawn request still in pending list")
		}
	}
}

func TestGetNotFound(t *testing.T) {
	if _, err := openTestStore(t).Get(context.Background(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}
