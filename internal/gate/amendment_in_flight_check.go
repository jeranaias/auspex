package gate

import (
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// AmendmentInFlightCheck refuses tool invocations while the engagement
// sits in amendment_pending state.
//
// The reason is a federal-customer correctness property: a tool call
// that fires while an amendment is being approved would race the
// scope change. If the amendment expands scope, the call might be
// allowed under the new policy but disallowed under the old; if the
// amendment contracts, the inverse. Either way, an investigator
// reading the audit chain after the fact can't tell which policy
// version the call was authorized under. The check refuses by
// default and lets the operator drain in-flight work via grandfathered
// timestamps.
//
// Exception: requests issued BEFORE the amendment was proposed. A
// long-running scan invocation that fired at T-5min should not be
// retroactively refused because the operator proposed an amendment
// at T-1min. The check uses Request.At vs Request.AmendmentProposedAt
// to grandfather pre-proposal requests through.
//
// When AmendmentProposedAt is zero (no proposal time available), the
// check refuses all requests — operator can re-propose with proper
// timestamping or roll the amendment back through the state machine.
type AmendmentInFlightCheck struct{}

// NewAmendmentInFlightCheck constructs the check. No config; the
// behaviour is uniform across deployments.
func NewAmendmentInFlightCheck(_ policy.AmendmentInFlightCheckConfig) *AmendmentInFlightCheck {
	return &AmendmentInFlightCheck{}
}

// Name returns the check identifier.
func (AmendmentInFlightCheck) Name() string { return "AmendmentInFlightCheck" }

// Evaluate refuses requests during amendment_pending unless the
// request predates the amendment proposal.
func (c *AmendmentInFlightCheck) Evaluate(req Request) Result {
	if !req.AmendmentPending {
		return Result{
			Decision: DecisionAllow,
			Reason:   "NO_AMENDMENT_IN_FLIGHT",
			Check:    c.Name(),
		}
	}

	requestAt := req.At
	if requestAt.IsZero() {
		requestAt = time.Now().UTC()
	}

	// Grandfather pre-proposal requests through. Equal timestamps
	// are deliberately on the refuse side: a request whose timestamp
	// equals the proposal time is racing the proposal and shouldn't
	// proceed.
	if !req.AmendmentProposedAt.IsZero() && requestAt.Before(req.AmendmentProposedAt) {
		return Result{
			Decision: DecisionAllow,
			Reason:   "GRANDFATHERED_PRE_PROPOSAL",
			Check:    c.Name(),
			Detail: map[string]any{
				"request_at":            requestAt.Format(time.RFC3339),
				"amendment_proposed_at": req.AmendmentProposedAt.Format(time.RFC3339),
				"message":               "request issued before amendment proposal; permitted",
			},
		}
	}

	detail := map[string]any{
		"message": "engagement is in amendment_pending state; tool invocations are refused until the amendment resolves",
	}
	if !req.AmendmentProposedAt.IsZero() {
		detail["amendment_proposed_at"] = req.AmendmentProposedAt.Format(time.RFC3339)
		detail["request_at"] = requestAt.Format(time.RFC3339)
	}
	return Result{
		Decision: DecisionRefuse,
		Reason:   "AMENDMENT_IN_FLIGHT",
		Check:    c.Name(),
		Detail:   detail,
	}
}
