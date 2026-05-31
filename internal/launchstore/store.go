// Package launchstore persists pending launch requests for the
// dual-control launch console.
//
// An operator requests a launch (engagement + goal + signed policy); the
// request lands here in state "pending" and NOTHING executes. Approvers
// then attach commitment receipts (each an ed25519-signed authorization
// bound to the engagement + goal + policy hash). Once enough distinct
// valid approvals accrue the request moves to "approved" and may be
// executed, transitioning to "launched". This store is the immutable
// who-approved-which-launch-when record federal deployments require; it
// mirrors the amendmentstore pattern.
package launchstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// State enumerates the launch-request lifecycle.
type State string

// Recognized states.
const (
	StatePending   State = "pending"   // requested, awaiting approvals
	StateApproved  State = "approved"  // enough distinct valid approvals; may execute
	StateLaunched  State = "launched"  // execution kicked off
	StateWithdrawn State = "withdrawn" // cancelled before launch
)

// Record is one persisted launch request.
type Record struct {
	RequestID         string
	EngagementID      string
	State             State
	ProposedBy        string
	ProposedAt        time.Time
	Goal              string
	PolicyHash        string
	Reason            string
	RequiredApprovals int
	Receipts          []string // each entry is a commitment-receipt YAML blob
	ApprovedBy        []string // distinct approver identities (denormalized)
	LaunchedAt        time.Time
}

// Errors returned by the store.
var (
	ErrNotFound      = errors.New("launch request not found")
	ErrAlreadyExists = errors.New("launch request already exists")
)

// Store persists launch requests. Implementations must be safe for
// concurrent use.
type Store interface {
	Create(ctx context.Context, r Record) error
	Get(ctx context.Context, requestID string) (*Record, error)
	ListByEngagement(ctx context.Context, engagementID string) ([]Record, error)
	ListPending(ctx context.Context) ([]Record, error)
	ListActive(ctx context.Context) ([]Record, error)
	AddApproval(ctx context.Context, requestID, approverID, receiptYAML string) error
	UpdateState(ctx context.Context, requestID string, newState State) error
	MarkLaunched(ctx context.Context, requestID string, at time.Time) error
	Close() error
}

// SQLiteStore is a SQLite-backed Store.
type SQLiteStore struct {
	db *sql.DB
}

// OpenSQLite opens (or creates) the launch store at path.
func OpenSQLite(path string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", path+"?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	s := &SQLiteStore{db: db}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the underlying database connection.
func (s *SQLiteStore) Close() error { return s.db.Close() }

func (s *SQLiteStore) migrate(ctx context.Context) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS launch_requests (
    request_id         TEXT PRIMARY KEY,
    engagement_id      TEXT NOT NULL,
    state              TEXT NOT NULL,
    proposed_by        TEXT NOT NULL,
    proposed_at        TIMESTAMP NOT NULL,
    goal               TEXT NOT NULL,
    policy_hash        TEXT NOT NULL DEFAULT '',
    reason             TEXT NOT NULL DEFAULT '',
    required_approvals INTEGER NOT NULL DEFAULT 2,
    receipts_json      TEXT NOT NULL DEFAULT '[]',
    approved_by_json   TEXT NOT NULL DEFAULT '[]',
    launched_at        TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_launch_engagement ON launch_requests(engagement_id);
CREATE INDEX IF NOT EXISTS idx_launch_state ON launch_requests(state);
`
	_, err := s.db.ExecContext(ctx, ddl)
	return err
}

// Create inserts a new launch request.
func (s *SQLiteStore) Create(ctx context.Context, r Record) error {
	if r.RequestID == "" || r.EngagementID == "" {
		return fmt.Errorf("request_id and engagement_id required")
	}
	if r.Goal == "" {
		return fmt.Errorf("goal required")
	}
	if r.State == "" {
		r.State = StatePending
	}
	if r.ProposedAt.IsZero() {
		r.ProposedAt = time.Now().UTC()
	}
	if r.RequiredApprovals <= 0 {
		r.RequiredApprovals = 2
	}
	receiptsJSON, err := marshalStrings(r.Receipts)
	if err != nil {
		return err
	}
	approvedJSON, err := marshalStrings(r.ApprovedBy)
	if err != nil {
		return err
	}
	const stmt = `INSERT INTO launch_requests
        (request_id, engagement_id, state, proposed_by, proposed_at, goal,
         policy_hash, reason, required_approvals, receipts_json, approved_by_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.db.ExecContext(ctx, stmt,
		r.RequestID, r.EngagementID, string(r.State), r.ProposedBy, r.ProposedAt.UTC(),
		r.Goal, r.PolicyHash, r.Reason, r.RequiredApprovals, receiptsJSON, approvedJSON)
	if err != nil && isUniqueViolation(err) {
		return fmt.Errorf("%w: %s", ErrAlreadyExists, r.RequestID)
	}
	return err
}

// Get reads a single launch request by id.
func (s *SQLiteStore) Get(ctx context.Context, requestID string) (*Record, error) {
	const stmt = `SELECT request_id, engagement_id, state, proposed_by, proposed_at, goal,
        policy_hash, reason, required_approvals, receipts_json, approved_by_json, launched_at
        FROM launch_requests WHERE request_id = ?`
	return scanRecord(s.db.QueryRowContext(ctx, stmt, requestID))
}

// ListByEngagement returns requests for engagementID, chronological.
func (s *SQLiteStore) ListByEngagement(ctx context.Context, engagementID string) ([]Record, error) {
	const stmt = `SELECT request_id, engagement_id, state, proposed_by, proposed_at, goal,
        policy_hash, reason, required_approvals, receipts_json, approved_by_json, launched_at
        FROM launch_requests WHERE engagement_id = ? ORDER BY proposed_at ASC`
	return s.queryRecords(ctx, stmt, engagementID)
}

// ListPending returns all requests awaiting approval, newest first.
func (s *SQLiteStore) ListPending(ctx context.Context) ([]Record, error) {
	const stmt = `SELECT request_id, engagement_id, state, proposed_by, proposed_at, goal,
        policy_hash, reason, required_approvals, receipts_json, approved_by_json, launched_at
        FROM launch_requests WHERE state = ? ORDER BY proposed_at DESC`
	return s.queryRecords(ctx, stmt, string(StatePending))
}

// ListActive returns requests still actionable in the launch console:
// pending (awaiting approval) AND approved (awaiting execution). Without
// the approved set, a launch that just reached its approval threshold would
// vanish from the hub before anyone could click execute.
func (s *SQLiteStore) ListActive(ctx context.Context) ([]Record, error) {
	const stmt = `SELECT request_id, engagement_id, state, proposed_by, proposed_at, goal,
        policy_hash, reason, required_approvals, receipts_json, approved_by_json, launched_at
        FROM launch_requests WHERE state IN (?, ?) ORDER BY proposed_at DESC`
	return s.queryRecords(ctx, stmt, string(StatePending), string(StateApproved))
}

func (s *SQLiteStore) queryRecords(ctx context.Context, stmt string, args ...any) ([]Record, error) {
	rows, err := s.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck
	var out []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// AddApproval appends a commitment receipt to the request and records the
// approver identity (deduped). It does NOT validate the receipt — callers
// verify the signature against the approver key set before calling. When
// the count of distinct approvers reaches RequiredApprovals the state
// advances to approved.
func (s *SQLiteStore) AddApproval(ctx context.Context, requestID, approverID, receiptYAML string) error {
	r, err := s.Get(ctx, requestID)
	if err != nil {
		return err
	}
	if r.State != StatePending {
		return fmt.Errorf("request %s is %s, not pending", requestID, r.State)
	}
	for _, a := range r.ApprovedBy {
		if a == approverID {
			return fmt.Errorf("approver %q already approved %s", approverID, requestID)
		}
	}
	r.Receipts = append(r.Receipts, receiptYAML)
	r.ApprovedBy = append(r.ApprovedBy, approverID)
	newState := r.State
	if len(r.ApprovedBy) >= r.RequiredApprovals {
		newState = StateApproved
	}
	receiptsJSON, err := marshalStrings(r.Receipts)
	if err != nil {
		return err
	}
	approvedJSON, err := marshalStrings(r.ApprovedBy)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE launch_requests SET receipts_json = ?, approved_by_json = ?, state = ? WHERE request_id = ?`,
		receiptsJSON, approvedJSON, string(newState), requestID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateState changes the lifecycle state of an existing request.
func (s *SQLiteStore) UpdateState(ctx context.Context, requestID string, newState State) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE launch_requests SET state = ? WHERE request_id = ?`, string(newState), requestID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkLaunched records that the request was executed.
func (s *SQLiteStore) MarkLaunched(ctx context.Context, requestID string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE launch_requests SET state = ?, launched_at = ? WHERE request_id = ?`,
		string(StateLaunched), at.UTC(), requestID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(...any) error
}

func scanRecord(row rowScanner) (*Record, error) {
	var (
		r            Record
		stateStr     string
		proposedAt   sql.NullTime
		launchedAt   sql.NullTime
		receiptsJSON string
		approvedJSON string
	)
	err := row.Scan(
		&r.RequestID, &r.EngagementID, &stateStr, &r.ProposedBy, &proposedAt, &r.Goal,
		&r.PolicyHash, &r.Reason, &r.RequiredApprovals, &receiptsJSON, &approvedJSON, &launchedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.State = State(stateStr)
	if proposedAt.Valid {
		r.ProposedAt = proposedAt.Time
	}
	if launchedAt.Valid {
		r.LaunchedAt = launchedAt.Time
	}
	if err := json.Unmarshal([]byte(receiptsJSON), &r.Receipts); err != nil {
		return nil, fmt.Errorf("decode receipts: %w", err)
	}
	if err := json.Unmarshal([]byte(approvedJSON), &r.ApprovedBy); err != nil {
		return nil, fmt.Errorf("decode approved_by: %w", err)
	}
	return &r, nil
}

// marshalStrings encodes a string slice as a JSON array, emitting "[]"
// (not "null") for nil/empty so the stored column is always a valid array.
func marshalStrings(v []string) (string, error) {
	if len(v) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unique")
}
