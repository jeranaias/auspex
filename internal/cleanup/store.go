package cleanup

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go sqlite driver
)

// Errors returned by store operations.
var (
	ErrNotFound      = errors.New("cleanup record not found")
	ErrAlreadyResolved = errors.New("cleanup record already resolved")
)

// Store is the cleanup_required persistence interface.
type Store interface {
	Create(ctx context.Context, r *Record) error
	Get(ctx context.Context, id string) (*Record, error)
	List(ctx context.Context) ([]Record, error)
	PendingForEngagement(ctx context.Context, engagementID string) ([]Record, error)
	PendingForTrigger(ctx context.Context, engagementID string, trigger Trigger) ([]Record, error)
	MarkVerified(ctx context.Context, id, actor, note string) error
	MarkTransferred(ctx context.Context, id, actor, note string) error
	Close() error
}

// SQLiteStore is the SQLite-backed Store implementation.
type SQLiteStore struct {
	db *sql.DB
}

// OpenSQLite opens (or creates) a SQLite-backed cleanup store at path.
//
// The store may share a database file with the engagement store; tables
// are namespaced by table name.
func OpenSQLite(path string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite",
		path+"?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	s := &SQLiteStore{db: db}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func (s *SQLiteStore) migrate(ctx context.Context) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS cleanup_required (
	id TEXT PRIMARY KEY,
	engagement_id TEXT NOT NULL,
	kind TEXT NOT NULL,
	scope_handle TEXT NOT NULL DEFAULT '',
	produced_by_invocation TEXT NOT NULL DEFAULT '',
	cleanup_method TEXT NOT NULL DEFAULT '',
	verification_predicate TEXT NOT NULL DEFAULT '',
	required_for TEXT NOT NULL DEFAULT 'engagement_close',
	status TEXT NOT NULL DEFAULT 'pending',
	created_at TIMESTAMP NOT NULL,
	last_attempt_at TIMESTAMP,
	resolved_at TIMESTAMP,
	resolved_by TEXT NOT NULL DEFAULT '',
	resolution_note TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_cleanup_engagement ON cleanup_required(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_cleanup_status ON cleanup_required(status);
`
	_, err := s.db.ExecContext(ctx, ddl)
	return err
}

// Close releases the database connection.
func (s *SQLiteStore) Close() error { return s.db.Close() }

// Create inserts a new cleanup record. If r.ID is empty, Create generates
// one and writes it back to *r.
func (s *SQLiteStore) Create(ctx context.Context, r *Record) error {
	if r == nil {
		return fmt.Errorf("nil record")
	}
	if r.EngagementID == "" {
		return fmt.Errorf("EngagementID required")
	}
	if r.Kind == "" {
		return fmt.Errorf("Kind required")
	}

	if r.ID == "" {
		id, err := newRecordID(time.Now().UTC())
		if err != nil {
			return err
		}
		r.ID = id
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
	}
	if r.Status == "" {
		r.Status = StatusPending
	}
	if len(r.RequiredFor) == 0 {
		r.RequiredFor = []Trigger{TriggerEngagementClose}
	}

	const stmt = `INSERT INTO cleanup_required
		(id, engagement_id, kind, scope_handle, produced_by_invocation,
		 cleanup_method, verification_predicate, required_for, status,
		 created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := s.db.ExecContext(ctx, stmt,
		r.ID, r.EngagementID, string(r.Kind), r.ScopeHandle,
		r.ProducedByInvocation, r.CleanupMethod, r.VerificationPredicate,
		serializeTriggers(r.RequiredFor), string(r.Status), r.CreatedAt,
	)
	return err
}

// Get reads a record by ID.
func (s *SQLiteStore) Get(ctx context.Context, id string) (*Record, error) {
	const stmt = `SELECT id, engagement_id, kind, scope_handle, produced_by_invocation,
		cleanup_method, verification_predicate, required_for, status, created_at,
		last_attempt_at, resolved_at, resolved_by, resolution_note
		FROM cleanup_required WHERE id = ?`
	row := s.db.QueryRowContext(ctx, stmt, id)
	return scanRecord(row)
}

// List returns all cleanup records.
func (s *SQLiteStore) List(ctx context.Context) ([]Record, error) {
	const stmt = `SELECT id, engagement_id, kind, scope_handle, produced_by_invocation,
		cleanup_method, verification_predicate, required_for, status, created_at,
		last_attempt_at, resolved_at, resolved_by, resolution_note
		FROM cleanup_required ORDER BY created_at ASC`
	rows, err := s.db.QueryContext(ctx, stmt)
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

// PendingForEngagement returns all pending records for an engagement.
func (s *SQLiteStore) PendingForEngagement(ctx context.Context, engagementID string) ([]Record, error) {
	const stmt = `SELECT id, engagement_id, kind, scope_handle, produced_by_invocation,
		cleanup_method, verification_predicate, required_for, status, created_at,
		last_attempt_at, resolved_at, resolved_by, resolution_note
		FROM cleanup_required
		WHERE engagement_id = ? AND status = 'pending'
		ORDER BY created_at ASC`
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

// PendingForTrigger returns pending records that apply to a specific trigger.
//
// Filters records where either: (a) RequiredFor is empty (defaults to
// engagement_close), or (b) RequiredFor contains the named trigger.
func (s *SQLiteStore) PendingForTrigger(ctx context.Context, engagementID string, trigger Trigger) ([]Record, error) {
	all, err := s.PendingForEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, r := range all {
		if r.IsRequiredAt(trigger) {
			out = append(out, r)
		}
	}
	return out, nil
}

// MarkVerified transitions a pending record to verified.
func (s *SQLiteStore) MarkVerified(ctx context.Context, id, actor, note string) error {
	return s.markResolved(ctx, id, StatusVerified, actor, note)
}

// MarkTransferred transitions a pending record to transferred.
//
// Used when cleanup is the customer's responsibility (e.g., harvested
// credentials the customer must rotate) and the customer has confirmed
// the obligation.
func (s *SQLiteStore) MarkTransferred(ctx context.Context, id, actor, note string) error {
	return s.markResolved(ctx, id, StatusTransferred, actor, note)
}

func (s *SQLiteStore) markResolved(ctx context.Context, id string, status Status, actor, note string) error {
	if actor == "" {
		return fmt.Errorf("actor required")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var current string
	if err := tx.QueryRowContext(ctx,
		`SELECT status FROM cleanup_required WHERE id = ?`, id).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if current != string(StatusPending) {
		return fmt.Errorf("%w: current status %s", ErrAlreadyResolved, current)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	const stmt = `UPDATE cleanup_required
		SET status = ?, resolved_at = ?, resolved_by = ?, resolution_note = ?,
		    last_attempt_at = ?
		WHERE id = ?`
	if _, err := tx.ExecContext(ctx, stmt,
		string(status), now, actor, note, now, id); err != nil {
		return err
	}
	return tx.Commit()
}

// --- helpers ---

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(row rowScanner) (*Record, error) {
	var (
		r              Record
		kind           string
		statusStr      string
		requiredFor    string
		createdAt      sql.NullTime
		lastAttemptAt  sql.NullTime
		resolvedAt     sql.NullTime
	)
	err := row.Scan(
		&r.ID, &r.EngagementID, &kind, &r.ScopeHandle, &r.ProducedByInvocation,
		&r.CleanupMethod, &r.VerificationPredicate, &requiredFor, &statusStr,
		&createdAt, &lastAttemptAt, &resolvedAt, &r.ResolvedBy, &r.ResolutionNote,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Kind = ArtifactKind(kind)
	r.Status = Status(statusStr)
	r.RequiredFor = parseTriggers(requiredFor)
	if createdAt.Valid {
		r.CreatedAt = createdAt.Time
	}
	if lastAttemptAt.Valid {
		r.LastAttemptAt = lastAttemptAt.Time
	}
	if resolvedAt.Valid {
		r.ResolvedAt = resolvedAt.Time
	}
	return &r, nil
}

func serializeTriggers(ts []Trigger) string {
	if len(ts) == 0 {
		return string(TriggerEngagementClose)
	}
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = string(t)
	}
	return strings.Join(out, ",")
}

func parseTriggers(s string) []Trigger {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]Trigger, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, Trigger(p))
		}
	}
	return out
}

// newRecordID generates a sortable, unique ID like cleanup-YYYYMMDD-HHMMSS-<8hex>.
func newRecordID(now time.Time) (string, error) {
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		return "", err
	}
	return fmt.Sprintf("cleanup-%s-%s",
		now.UTC().Format("20060102-150405"),
		hex.EncodeToString(rnd)), nil
}
