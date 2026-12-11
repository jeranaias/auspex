package engagement

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go sqlite driver

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/cleanup"
)

// Store is the engagement persistence interface. SQLite-backed in v0.1;
// the abstraction supports Postgres for production deployments.
type Store interface {
	Create(ctx context.Context, eng Engagement) error
	Get(ctx context.Context, id string) (*Engagement, error)
	List(ctx context.Context) ([]Engagement, error)
	Transition(ctx context.Context, t Transition) (*Engagement, error)
	Close() error
}

// SQLiteStore is the SQLite-backed Store implementation.
//
// AuditRegistry is optional; when set, every successful transition produces
// a state_transition audit entry on the engagement's per-engagement chain.
// Transitions are atomic across the SQL commit and audit append (audit
// append happens before commit; rollback skips audit).
//
// CleanupStore is optional; when set, the close transition refuses with
// ErrCleanupPending if any cleanup record is pending under the
// engagement_close trigger. Set via SetCleanupStore.
type SQLiteStore struct {
	db               *sql.DB
	auditRegistry    audit.Registry
	cleanupStore     cleanup.Store
	cleanupVerifiers *cleanup.VerifierRegistry

	mu sync.Mutex
}

// OpenSQLite opens (or creates) a SQLite-backed engagement store at path,
// wiring the supplied audit Registry for state-transition appends.
//
// reg may be nil for tests that don't need audit-coupled transitions.
func OpenSQLite(path string, reg audit.Registry) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", path+"?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	s := &SQLiteStore{db: db, auditRegistry: reg}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func (s *SQLiteStore) migrate(ctx context.Context) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS engagements (
	id TEXT PRIMARY KEY,
	state TEXT NOT NULL,
	policy_hash TEXT NOT NULL DEFAULT '',
	policy_signature TEXT NOT NULL DEFAULT '',
	policy_signed_by TEXT NOT NULL DEFAULT '',
	policy_version INTEGER NOT NULL DEFAULT 1,
	created_at TIMESTAMP NOT NULL,
	state_changed_at TIMESTAMP NOT NULL,
	metadata TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_engagements_state ON engagements(state);
`
	if _, err := s.db.ExecContext(ctx, ddl); err != nil {
		return err
	}
	// Idempotent column add for stores predating the evidence-key
	// lifecycle. ALTER TABLE ... ADD COLUMN ... is the SQLite idiom;
	// we ignore the error if the column already exists.
	if _, err := s.db.ExecContext(ctx,
		`ALTER TABLE engagements ADD COLUMN evidence_key_ref TEXT NOT NULL DEFAULT ''`,
	); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("migrate evidence_key_ref: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`ALTER TABLE engagements ADD COLUMN pending_amendment_id TEXT NOT NULL DEFAULT ''`,
	); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("migrate pending_amendment_id: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`ALTER TABLE engagements ADD COLUMN tenant TEXT NOT NULL DEFAULT ''`,
	); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("migrate tenant: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`CREATE INDEX IF NOT EXISTS idx_engagements_tenant ON engagements(tenant)`,
	); err != nil {
		return fmt.Errorf("migrate idx_engagements_tenant: %w", err)
	}
	// v0.6: persistent gate cache substrate. Stores the signed policy
	// YAML so a restarted control plane can rebuild gates lazily from
	// store lookup instead of forcing operators to re-POST every active
	// engagement (closes the "gate cache lost on restart" caveat in
	// CHANGELOG + v0.6.0-rc1 release notes). Empty default preserves
	// back-compat with rows written before this column existed.
	if _, err := s.db.ExecContext(ctx,
		`ALTER TABLE engagements ADD COLUMN policy_content TEXT NOT NULL DEFAULT ''`,
	); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("migrate policy_content: %w", err)
	}
	return nil
}

// isDuplicateColumnError matches SQLite's "duplicate column name" error
// without pulling in a driver-specific error code lookup.
func isDuplicateColumnError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "duplicate column name")
}

// Close releases the underlying database connection.
func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// SetCleanupStore wires a cleanup.Store into the engagement store. Future
// transitions to closed will check for pending cleanup records and refuse
// with ErrCleanupPending if any are found.
func (s *SQLiteStore) SetCleanupStore(cs cleanup.Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupStore = cs
}

// SetCleanupVerifiers wires a verifier registry into the close-path.
// On engagement close, each pending cleanup record's predicate is
// looked up in the registry and run; a successful verify upgrades
// the record to verified status before the close gate evaluates,
// reducing operator overhead. Records whose predicates are not
// registered, or whose verifier reports an error, remain pending
// and the close still refuses with ErrCleanupPending.
func (s *SQLiteStore) SetCleanupVerifiers(reg *cleanup.VerifierRegistry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupVerifiers = reg
}

// Create inserts a new engagement in the draft state.
func (s *SQLiteStore) Create(ctx context.Context, eng Engagement) error {
	if eng.ID == "" {
		return fmt.Errorf("engagement.id required")
	}
	if eng.State == "" {
		eng.State = StateDraft
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if eng.CreatedAt.IsZero() {
		eng.CreatedAt = now
	}
	if eng.StateChangedAt.IsZero() {
		eng.StateChangedAt = now
	}
	mdJSON, err := metadataJSON(eng.Metadata)
	if err != nil {
		return err
	}

	const stmt = `INSERT INTO engagements
		(id, state, policy_hash, policy_signature, policy_signed_by, policy_version,
		 created_at, state_changed_at, metadata, evidence_key_ref, pending_amendment_id, tenant, policy_content)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err = s.db.ExecContext(ctx, stmt,
		eng.ID, string(eng.State), eng.PolicyHash, eng.PolicySignature,
		eng.PolicySignedBy, policyVersionOrDefault(eng.PolicyVersion),
		eng.CreatedAt.UTC(), eng.StateChangedAt.UTC(), mdJSON, eng.EvidenceKeyRef,
		eng.PendingAmendmentID, eng.Tenant, eng.PolicyContent)

	if err != nil {
		// SQLite constraint violation maps to ErrAlreadyExists for cleaner UX.
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: %s", ErrAlreadyExists, eng.ID)
		}
		return fmt.Errorf("insert: %w", err)
	}
	return nil
}

// Get reads a single engagement by ID.
func (s *SQLiteStore) Get(ctx context.Context, id string) (*Engagement, error) {
	const stmt = `SELECT id, state, policy_hash, policy_signature, policy_signed_by,
		policy_version, created_at, state_changed_at, metadata, evidence_key_ref,
		pending_amendment_id, tenant, policy_content
		FROM engagements WHERE id = ?`

	row := s.db.QueryRowContext(ctx, stmt, id)
	return scanEngagement(row)
}

// List returns all engagements ordered by created_at ascending.
// Single-tenant deployments use this; multi-tenant deployments
// should call ListByTenant.
func (s *SQLiteStore) List(ctx context.Context) ([]Engagement, error) {
	const stmt = `SELECT id, state, policy_hash, policy_signature, policy_signed_by,
		policy_version, created_at, state_changed_at, metadata, evidence_key_ref,
		pending_amendment_id, tenant, policy_content
		FROM engagements ORDER BY created_at ASC`

	rows, err := s.db.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck

	var out []Engagement
	for rows.Next() {
		eng, err := scanEngagement(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *eng)
	}
	return out, rows.Err()
}

// ListByTenant returns engagements scoped to tenant. An empty
// tenant string matches engagements with no tenant set (the
// legacy / single-tenant case), preserving back-compat. The
// control plane uses this in multi-tenant deployments to
// prevent cross-tenant visibility.
func (s *SQLiteStore) ListByTenant(ctx context.Context, tenant string) ([]Engagement, error) {
	const stmt = `SELECT id, state, policy_hash, policy_signature, policy_signed_by,
		policy_version, created_at, state_changed_at, metadata, evidence_key_ref,
		pending_amendment_id, tenant, policy_content
		FROM engagements WHERE tenant = ? ORDER BY created_at ASC`

	rows, err := s.db.QueryContext(ctx, stmt, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck

	var out []Engagement
	for rows.Next() {
		eng, err := scanEngagement(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *eng)
	}
	return out, rows.Err()
}

// Transition atomically updates the engagement's state if the requested
// transition is legal and preconditions are satisfied.
//
// On success: writes an audit entry (if the store has an audit writer)
// and returns the updated engagement.
//
// On failure (illegal transition, precondition fail, persistence error):
// no state change is committed and no audit entry is written.
func (s *SQLiteStore) Transition(ctx context.Context, t Transition) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	eng, err := getInTx(ctx, tx, t.EngagementID)
	if err != nil {
		return nil, err
	}

	t.From = eng.State
	if t.At.IsZero() {
		t.At = time.Now().UTC().Truncate(time.Microsecond)
	}

	if err := validateTransition(eng, t); err != nil {
		return nil, err
	}

	// Cleanup gate: closing requires no pending cleanup records.
	if t.To == StateClosed && s.cleanupStore != nil {
		pending, err := s.cleanupStore.PendingForTrigger(ctx, eng.ID, cleanup.TriggerEngagementClose)
		if err != nil {
			return nil, fmt.Errorf("cleanup query: %w", err)
		}
		// If a verifier registry is configured, run each pending
		// record's predicate. Successful verifications upgrade the
		// record to verified status; the second pass below reads
		// only records that remain pending after verification.
		if s.cleanupVerifiers != nil && len(pending) > 0 {
			for i := range pending {
				r := &pending[i]
				if err := s.cleanupVerifiers.Verify(ctx, r); err == nil {
					if r.VerificationPredicate != "" {
						_ = s.cleanupStore.MarkVerified(ctx, r.ID, "verifier:"+r.VerificationPredicate,
							"automated predicate verification on close")
					}
				}
			}
			// Re-fetch after verification.
			pending, err = s.cleanupStore.PendingForTrigger(ctx, eng.ID, cleanup.TriggerEngagementClose)
			if err != nil {
				return nil, fmt.Errorf("cleanup re-query: %w", err)
			}
		}
		if len(pending) > 0 {
			kinds := make([]string, 0, len(pending))
			for _, r := range pending {
				kinds = append(kinds, string(r.Kind))
			}
			return nil, fmt.Errorf("%w: %d pending (%s)",
				ErrCleanupPending, len(pending), strings.Join(kinds, ","))
		}
	}

	// pending_amendment_id is set when entering amendment_pending and
	// cleared on every other transition. The "set" path uses the
	// transition's AmendmentID (validated upstream); the "clear"
	// path uses an empty string.
	pendingAmendment := ""
	if t.To == StateAmendmentPending {
		pendingAmendment = t.AmendmentID
	}

	const stmt = `UPDATE engagements SET state = ?, state_changed_at = ?, pending_amendment_id = ? WHERE id = ?`
	if _, err := tx.ExecContext(ctx, stmt, string(t.To), t.At, pendingAmendment, eng.ID); err != nil {
		return nil, fmt.Errorf("update: %w", err)
	}

	if s.auditRegistry != nil {
		w, err := s.auditRegistry.For(eng.ID)
		if err != nil {
			return nil, fmt.Errorf("audit registry: %w", err)
		}
		if _, auditErr := w.Append(audit.Entry{
			EngagementID: eng.ID,
			Kind:         audit.KindStateTransition,
			Stage:        audit.StageRecord,
			Outcome:      audit.OutcomeRecord,
			Detail: map[string]any{
				"from":   string(t.From),
				"to":     string(t.To),
				"actor":  t.Actor,
				"reason": t.Reason,
			},
		}); auditErr != nil {
			return nil, fmt.Errorf("audit: %w", auditErr)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}

	eng.State = t.To
	eng.StateChangedAt = t.At
	eng.PendingAmendmentID = pendingAmendment
	return eng, nil
}

// --- helpers ---

type rowScanner interface {
	Scan(dest ...any) error
}

func scanEngagement(row rowScanner) (*Engagement, error) {
	var (
		eng     Engagement
		mdJSON  string
		stateS  string
		created sql.NullTime
		changed sql.NullTime
	)
	err := row.Scan(
		&eng.ID, &stateS, &eng.PolicyHash, &eng.PolicySignature, &eng.PolicySignedBy,
		&eng.PolicyVersion, &created, &changed, &mdJSON, &eng.EvidenceKeyRef,
		&eng.PendingAmendmentID, &eng.Tenant, &eng.PolicyContent,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	eng.State = State(stateS)
	if created.Valid {
		eng.CreatedAt = created.Time
	}
	if changed.Valid {
		eng.StateChangedAt = changed.Time
	}
	if mdJSON != "" && mdJSON != "{}" {
		md := map[string]string{}
		if err := json.Unmarshal([]byte(mdJSON), &md); err != nil {
			return nil, fmt.Errorf("metadata: %w", err)
		}
		eng.Metadata = md
	}
	return &eng, nil
}

func getInTx(ctx context.Context, tx *sql.Tx, id string) (*Engagement, error) {
	const stmt = `SELECT id, state, policy_hash, policy_signature, policy_signed_by,
		policy_version, created_at, state_changed_at, metadata, evidence_key_ref,
		pending_amendment_id, tenant, policy_content
		FROM engagements WHERE id = ?`
	return scanEngagement(tx.QueryRowContext(ctx, stmt, id))
}

func metadataJSON(md map[string]string) (string, error) {
	if len(md) == 0 {
		return "{}", nil
	}
	b, err := json.Marshal(md)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func policyVersionOrDefault(v int) int {
	if v == 0 {
		return 1
	}
	return v
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	// modernc.org/sqlite reports "constraint failed: UNIQUE constraint failed".
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "constraint failed")
}
