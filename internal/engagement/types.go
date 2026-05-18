// Package engagement implements the auspex engagement state machine
// and persistence.
//
// An engagement progresses through states from draft through closed/archived,
// with each transition validated by the state machine and recorded in the
// audit chain. The state machine is the orchestration substrate every other
// component coordinates around.
//
// State diagram (see docs/02-SCOPE-AS-CODE.md "State machine additions"):
//
//	draft → authorized → active ⇄ paused
//	                       ↓
//	                       contraction_pending → cleanup → active (under new policy)
//	                       ↓
//	                       cleanup → closed → archived
package engagement

import (
	"errors"
	"fmt"
	"time"
)

// State enumerates engagement lifecycle states.
type State string

// Recognized states.
const (
	StateDraft              State = "draft"
	StateAuthorized         State = "authorized"
	StateActive             State = "active"
	StatePaused             State = "paused"
	StateAmendmentPending   State = "amendment_pending"
	StateContractionPending State = "contraction_pending"
	StateCleanup            State = "cleanup"
	StateClosed             State = "closed"
	StateArchived           State = "archived"
)

// AllStates returns the recognized states in canonical order.
func AllStates() []State {
	return []State{
		StateDraft,
		StateAuthorized,
		StateActive,
		StatePaused,
		StateAmendmentPending,
		StateContractionPending,
		StateCleanup,
		StateClosed,
		StateArchived,
	}
}

// IsTerminal reports whether a state has no further transitions.
func (s State) IsTerminal() bool {
	return s == StateArchived
}

// Engagement is the persisted state of an offensive engagement.
type Engagement struct {
	ID              string
	State           State
	PolicyHash      string // sha256:<hex> of canonical policy form
	PolicySignature string // ed25519:<base64url> signature
	PolicySignedBy  string // operator identifier
	PolicyVersion   int    // increments on amendments

	// PolicyContent is the YAML serialization of the signed signet
	// policy, persisted at engagement creation. Lets the control plane
	// rebuild its in-memory gate cache after a restart without requiring
	// operators to re-POST every active engagement (closes the "gate
	// cache lost on restart" caveat in v0.5.x). Empty for engagements
	// created before the persistent-cache lifecycle was wired -- they
	// continue to hit the in-memory cache only.
	PolicyContent string

	CreatedAt      time.Time
	StateChangedAt time.Time
	Metadata       map[string]string

	// EvidenceKeyRef is an opaque reference to the per-engagement
	// evidence-bundle encryption key, generated at engagement creation
	// and resolved by an evidence.KeyRegistry when bundles are written
	// or read. Empty for engagements created before the key lifecycle
	// was wired (or in tests that skip key generation).
	EvidenceKeyRef string

	// PendingAmendmentID names the amendment under proposal when
	// State == amendment_pending. Cleared on transition out of that
	// state. AmendmentInFlightCheck (PR 2.5) refuses tool invocations
	// while this is set.
	PendingAmendmentID string

	// Tenant is the tenant identifier for multi-tenant
	// deployments. Empty in single-tenant / legacy deployments.
	// The control plane filters List / Get / Transition / Invoke
	// against the caller's tenant from the auth token. Empty
	// tenant in the engagement record matches empty tenant on
	// the caller; cross-tenant access is rejected with 404 (not
	// 403, to avoid leaking the existence of other tenants'
	// engagements).
	Tenant string
}

// Transition represents a state-machine transition request.
type Transition struct {
	EngagementID string
	From         State
	To           State
	Actor        string // operator identifier
	Reason       string // free-form; required for non-routine transitions
	At           time.Time

	// AmendmentID is set when transitioning into amendment_pending.
	// Cleared on transition out of amendment_pending; the store
	// persists this on the engagement record's PendingAmendmentID
	// column. Required when To == StateAmendmentPending.
	AmendmentID string
}

// Errors returned by state-machine operations.
var (
	ErrNotFound          = errors.New("engagement not found")
	ErrInvalidTransition = errors.New("invalid state transition")
	ErrPreconditionFail  = errors.New("transition precondition not satisfied")
	ErrAlreadyExists     = errors.New("engagement already exists")
	ErrTerminalState     = errors.New("engagement is in a terminal state")
	ErrCleanupPending    = errors.New("cannot close: pending cleanup records")
)

// transitionRules declares the legal (from, to) state pairs.
//
// Each rule may carry preconditions enforced by validateTransition.
type transitionRules map[State]map[State]bool

func legalTransitions() transitionRules {
	return transitionRules{
		StateDraft: {
			StateAuthorized: true,
		},
		StateAuthorized: {
			StateActive: true,
			StateClosed: true, // engagement aborted before activation
		},
		StateActive: {
			StatePaused:             true,
			StateAmendmentPending:   true,
			StateContractionPending: true,
			StateCleanup:            true,
			StateClosed:             true,
		},
		StatePaused: {
			StateActive: true,
			StateClosed: true,
		},
		StateAmendmentPending: {
			// Amendment landed: back to active under the new policy.
			StateActive: true,
			// Amendment proposed contraction: drains via contraction
			// flow rather than direct active-resume.
			StateContractionPending: true,
			// Amendment withdrawn before apply: revert.
			StateClosed: true,
		},
		StateContractionPending: {
			StateCleanup: true,
			StateActive:  true, // contraction reverted before apply
		},
		StateCleanup: {
			StateActive: true, // mid-engagement cleanup completing back to active
			StateClosed: true,
		},
		StateClosed: {
			StateArchived: true,
		},
		// Archived: terminal; no transitions out
	}
}

// validateTransition enforces structural and precondition rules.
//
// Structural: only legal (from, to) pairs are accepted.
// Precondition: certain transitions require state on the engagement itself
//   - draft → authorized requires policy_signature populated
//   - authorized → active requires policy_signature populated and verified
//     (verification happens in caller before this returns; this is the
//     structural shape check)
func validateTransition(eng *Engagement, t Transition) error {
	if eng == nil {
		return ErrNotFound
	}
	if eng.State.IsTerminal() {
		return fmt.Errorf("%w: from %s", ErrTerminalState, eng.State)
	}

	rules := legalTransitions()
	allowed, ok := rules[eng.State]
	if !ok || !allowed[t.To] {
		return fmt.Errorf("%w: %s → %s not permitted", ErrInvalidTransition, eng.State, t.To)
	}

	// Preconditions tied to the engagement record state.
	switch t.To {
	case StateAuthorized:
		if eng.PolicySignature == "" {
			return fmt.Errorf("%w: %s → authorized requires policy_signature",
				ErrPreconditionFail, eng.State)
		}
		if eng.PolicyHash == "" {
			return fmt.Errorf("%w: %s → authorized requires policy_hash",
				ErrPreconditionFail, eng.State)
		}
	case StateActive:
		// Re-entry from paused/cleanup keeps existing policy material.
		// Initial authorization → active still requires signature
		// (which it must have to be in authorized state).
		if eng.PolicySignature == "" {
			return fmt.Errorf("%w: cannot enter active without policy_signature",
				ErrPreconditionFail)
		}
	case StateClosed:
		// Closing requires all cleanup verified — caller wires the cleanup
		// table cross-check; this layer enforces structural transition.
		// Actor + reason required.
		if t.Actor == "" {
			return fmt.Errorf("%w: closing requires actor", ErrPreconditionFail)
		}
	case StateAmendmentPending:
		// Transitioning into amendment_pending requires naming the
		// amendment; the gate uses the named amendment id to bound
		// AmendmentInFlightCheck refusals to the affected engagement.
		if t.AmendmentID == "" {
			return fmt.Errorf("%w: amendment_pending requires amendment_id", ErrPreconditionFail)
		}
	}

	if t.Actor == "" {
		return fmt.Errorf("%w: actor required on every transition", ErrPreconditionFail)
	}
	return nil
}
