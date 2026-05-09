// Package cleanup implements the auspex cleanup_required machinery.
//
// Wrappers that produce engagement-side artifacts (implants, accounts,
// credentials, persistence mechanisms, files, sessions) declare them at
// invocation time. The cleanup store records each artifact and the
// engagement state machine refuses to transition to closed while any
// record is pending.
//
// See docs/08-TOOL-FABRIC.md "Cleanup obligations" for the spec this
// package implements.
package cleanup

import "time"

// SchemaVersion is the cleanup record schema version.
const SchemaVersion = 1

// ArtifactKind enumerates engagement-side artifact categories.
//
// New kinds add via wrapper SDK with a default cleanup method and
// verification predicate per docs/08-TOOL-FABRIC.md taxonomy.
type ArtifactKind string

// Recognized artifact kinds.
const (
	KindImplant                  ArtifactKind = "implant"
	KindAccount                  ArtifactKind = "account"
	KindCredential               ArtifactKind = "credential"
	KindPersistenceRegistry      ArtifactKind = "persistence_registry"
	KindPersistenceScheduledTask ArtifactKind = "persistence_scheduled_task"
	KindPersistenceService       ArtifactKind = "persistence_service"
	KindPersistenceCertificate   ArtifactKind = "persistence_certificate"
	KindPersistenceGPOMod        ArtifactKind = "persistence_gpo_mod"
	KindFile                     ArtifactKind = "file"
	KindNetworkSession           ArtifactKind = "network_session"
	KindProcess                  ArtifactKind = "process"
	KindTunnel                   ArtifactKind = "tunnel"
	KindLogMarker                ArtifactKind = "log_marker"
)

// Status is the lifecycle stage of a cleanup record.
type Status string

// Recognized statuses.
const (
	// StatusPending: the artifact exists on the target and has not been
	// removed/verified.
	StatusPending Status = "pending"

	// StatusVerified: cleanup succeeded; the verification predicate confirmed
	// the artifact is no longer present.
	StatusVerified Status = "verified"

	// StatusTransferred: cleanup is the customer's responsibility now (e.g.,
	// harvested credential customer must rotate). Customer has acknowledged
	// the obligation.
	StatusTransferred Status = "transferred"
)

// IsResolved reports whether a status counts as cleanup-complete.
// Both verified and transferred are acceptable for engagement close.
func (s Status) IsResolved() bool {
	return s == StatusVerified || s == StatusTransferred
}

// Trigger names a condition under which cleanup is required.
type Trigger string

// Recognized triggers.
const (
	// TriggerEngagementClose: cleanup must be resolved before the
	// engagement transitions to closed.
	TriggerEngagementClose Trigger = "engagement_close"

	// TriggerScopeContraction: cleanup must be resolved before a scope
	// contraction affecting the artifact's host or asset takes effect.
	// Detail in scope_handle field tells the contraction logic which
	// records apply.
	TriggerScopeContraction Trigger = "scope_contraction"
)

// Record is one row in the cleanup_required ledger.
type Record struct {
	// ID is a unique identifier (sortable, time-prefixed).
	ID string

	EngagementID string

	// Kind names the artifact category (implant, account, credential, etc.).
	Kind ArtifactKind

	// ScopeHandle identifies the artifact's location/scope (e.g., "host:10.10.0.42",
	// "user:domain\\service-acct"). Used by scope-contraction filtering.
	ScopeHandle string

	// ProducedByInvocation is the wrapper invocation ID that created this
	// artifact. Cross-references the audit chain and evidence bundles.
	ProducedByInvocation string

	// CleanupMethod is the wrapper-defined approach for resolving this
	// artifact (e.g., "sliver_implant_retire", "registry_value_delete",
	// "cred_store_flush", "customer_rotation_request").
	CleanupMethod string

	// VerificationPredicate is the check the orchestrator uses to confirm
	// cleanup succeeded (e.g., "implant_no_callback", "registry_value_absent").
	VerificationPredicate string

	// RequiredFor lists the triggers under which this record must be resolved.
	// Default: [engagement_close].
	RequiredFor []Trigger

	Status Status

	// CreatedAt is when the artifact was first recorded.
	CreatedAt time.Time

	// LastAttemptAt is when cleanup was last attempted (zero if never).
	LastAttemptAt time.Time

	// ResolvedAt is when the record transitioned to verified or transferred
	// (zero while pending).
	ResolvedAt time.Time

	// ResolvedBy identifies the actor that marked the record resolved.
	ResolvedBy string

	// ResolutionNote is operator-provided context (e.g., for transfer:
	// "customer Acme confirmed credential rotation 2026-05-25").
	ResolutionNote string
}

// IsRequiredAt reports whether this record applies to a particular trigger.
// If RequiredFor is empty, defaults to engagement_close-only.
func (r *Record) IsRequiredAt(t Trigger) bool {
	if len(r.RequiredFor) == 0 {
		return t == TriggerEngagementClose
	}
	for _, x := range r.RequiredFor {
		if x == t {
			return true
		}
	}
	return false
}
