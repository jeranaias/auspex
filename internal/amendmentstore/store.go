// Package amendmentstore persists proposed and applied amendments
// for an engagement.
//
// The store is the bridge between the UI propose-form and the CLI
// sign+apply path. An operator proposes via UI, downloads the
// canonical YAML, the AO signs offline with auspex-policyc
// sign-amendment, and the operator applies via auspex-policyc amend
// (which writes the resulting policy receipt back via this store).
package amendmentstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// State enumerates the amendment lifecycle states.
type State string

// Recognized states.
const (
	StateProposed  State = "proposed"  // drafted but unsigned
	StateSigned    State = "signed"    // AO has signed
	StateApplied   State = "applied"   // applied to the engagement; receipt on the in-effect policy
	StateWithdrawn State = "withdrawn" // proposed amendment cancelled before apply
)

// Record is the persisted amendment row.
type Record struct {
	AmendmentID  string
	EngagementID string
	Shape        string
	State        State
	ProposedBy   string
	ProposedAt   time.Time
	Reason       string
	YAMLBody     string // canonical amendment YAML (with or without signature depending on state)
	SignedBy     string
	SignedAt     time.Time
	AppliedAt    time.Time
}

// Errors returned by the store.
var (
	ErrNotFound      = errors.New("amendment not found")
	ErrAlreadyExists = errors.New("amendment already exists")
)

// Store persists amendment records for an engagement. Implementations
// must be safe for concurrent use.
type Store interface {
	Create(ctx context.Context, r Record) error
	Get(ctx context.Context, amendmentID string) (*Record, error)
	ListByEngagement(ctx context.Context, engagementID string) ([]Record, error)
	UpdateState(ctx context.Context, amendmentID string, newState State) error
	UpdateSignature(ctx context.Context, amendmentID, signedBy string, signedAt time.Time, signedYAML string) error
	MarkApplied(ctx context.Context, amendmentID string, at time.Time) error
	// ResolveAmendment returns the canonical YAML body for
	// amendmentID. Satisfies gate.AmendmentResolver so the gate
	// can re-verify AO signatures cryptographically against
	// stored amendment bytes.
	ResolveAmendment(amendmentID string) ([]byte, error)
	Close() error
}

// SQLiteStore is a SQLite-backed Store.
type SQLiteStore struct {
	db *sql.DB
}

// OpenSQLite opens (or creates) the amendment store at path.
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
CREATE TABLE IF NOT EXISTS amendments (
    amendment_id  TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    shape         TEXT NOT NULL,
    state         TEXT NOT NULL,
    proposed_by   TEXT NOT NULL,
    proposed_at   TIMESTAMP NOT NULL,
    reason        TEXT NOT NULL DEFAULT '',
    yaml_body     TEXT NOT NULL DEFAULT '',
    signed_by     TEXT NOT NULL DEFAULT '',
    signed_at     TIMESTAMP,
    applied_at    TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_amendments_engagement ON amendments(engagement_id);
`
	_, err := s.db.ExecContext(ctx, ddl)
	return err
}

// Create inserts a new amendment row.
func (s *SQLiteStore) Create(ctx context.Context, r Record) error {
	if r.AmendmentID == "" || r.EngagementID == "" {
		return fmt.Errorf("amendment_id and engagement_id required")
	}
	if r.State == "" {
		r.State = StateProposed
	}
	if r.ProposedAt.IsZero() {
		r.ProposedAt = time.Now().UTC()
	}
	const stmt = `INSERT INTO amendments
        (amendment_id, engagement_id, shape, state, proposed_by, proposed_at, reason, yaml_body)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.ExecContext(ctx, stmt,
		r.AmendmentID, r.EngagementID, r.Shape, string(r.State),
		r.ProposedBy, r.ProposedAt.UTC(), r.Reason, r.YAMLBody)
	if err != nil && isUniqueViolation(err) {
		return fmt.Errorf("%w: %s", ErrAlreadyExists, r.AmendmentID)
	}
	return err
}

// Get reads a single amendment by id.
func (s *SQLiteStore) Get(ctx context.Context, amendmentID string) (*Record, error) {
	const stmt = `SELECT amendment_id, engagement_id, shape, state, proposed_by, proposed_at,
        reason, yaml_body, signed_by, signed_at, applied_at FROM amendments WHERE amendment_id = ?`
	row := s.db.QueryRowContext(ctx, stmt, amendmentID)
	return scanRecord(row)
}

// ListByEngagement returns amendments for engagementID, ordered by
// proposed_at ascending (chronological).
func (s *SQLiteStore) ListByEngagement(ctx context.Context, engagementID string) ([]Record, error) {
	const stmt = `SELECT amendment_id, engagement_id, shape, state, proposed_by, proposed_at,
        reason, yaml_body, signed_by, signed_at, applied_at FROM amendments
        WHERE engagement_id = ? ORDER BY proposed_at ASC`
	rows, err := s.db.QueryContext(ctx, stmt, engagementID)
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

// UpdateState changes the lifecycle state of an existing amendment.
func (s *SQLiteStore) UpdateState(ctx context.Context, amendmentID string, newState State) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE amendments SET state = ? WHERE amendment_id = ?`,
		string(newState), amendmentID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateSignature stores the AO signature on an amendment row.
func (s *SQLiteStore) UpdateSignature(ctx context.Context, amendmentID, signedBy string, signedAt time.Time, signedYAML string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE amendments SET signed_by = ?, signed_at = ?, yaml_body = ?, state = ? WHERE amendment_id = ?`,
		signedBy, signedAt.UTC(), signedYAML, string(StateSigned), amendmentID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ResolveAmendment returns the YAML body bytes for amendmentID.
// Implements gate.AmendmentResolver so the gate's
// AmendmentAuthorityCheck can re-verify the AO signature against
// the canonical amendment bytes at gate-load time.
//
// Uses context.Background internally because the gate.AmendmentResolver
// interface is context-free (called inside Check.Evaluate which
// doesn't take a context). For long-running stores or remote
// resolvers, wrap with a context-aware adapter.
func (s *SQLiteStore) ResolveAmendment(amendmentID string) ([]byte, error) {
	r, err := s.Get(context.Background(), amendmentID)
	if err != nil {
		return nil, err
	}
	if r.YAMLBody == "" {
		return nil, fmt.Errorf("%w: amendment %s has no stored YAML body",
			ErrNotFound, amendmentID)
	}
	return []byte(r.YAMLBody), nil
}

// MarkApplied marks the amendment applied at the given time and
// transitions state to applied.
func (s *SQLiteStore) MarkApplied(ctx context.Context, amendmentID string, at time.Time) error {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE amendments SET state = ?, applied_at = ? WHERE amendment_id = ?`,
		string(StateApplied), at.UTC(), amendmentID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// scanRecord reads one row into a Record.
type rowScanner interface {
	Scan(...any) error
}

func scanRecord(row rowScanner) (*Record, error) {
	var (
		r          Record
		stateStr   string
		signedAt   sql.NullTime
		appliedAt  sql.NullTime
		proposedAt sql.NullTime
	)
	err := row.Scan(
		&r.AmendmentID, &r.EngagementID, &r.Shape, &stateStr,
		&r.ProposedBy, &proposedAt, &r.Reason, &r.YAMLBody,
		&r.SignedBy, &signedAt, &appliedAt,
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
	if signedAt.Valid {
		r.SignedAt = signedAt.Time
	}
	if appliedAt.Valid {
		r.AppliedAt = appliedAt.Time
	}
	return &r, nil
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unique")
}
