// Package interop -- AGTAdapter integrates auspex with Microsoft's
// Agent Governance Toolkit (AGT, MIT-licensed, public release
// 2026-04-02). AGT ships agent-governance primitives -- policy bundles,
// agent-decision audit hooks, evidence-anchor surfaces -- and a number
// of federal customers are standardizing on it as the substrate for
// "responsible agent" deployment programs.
//
// auspex's signet layer + HMAC audit chain solves the SAME problem at a
// stricter contract level (cryptographic policy + dual-operator sign-off
// + court-admissible RFC 3161 anchors). Rather than replace AGT for
// customers who already have AGT pipelines, this adapter lets auspex
// emit governance-decision events INTO an AGT-shaped audit surface so
// the same agent run streams to both:
//   - the auspex chain (cryptographic, AO-grade)
//   - the AGT audit feed (OpenTelemetry-shaped, ops-team-familiar)
//
// Federal-fit framing: auspex remains the source of cryptographic
// truth; AGT is the observability mirror for tooling that already
// onboarded to Microsoft's stack. No demotion of the auspex chain --
// it remains the artifact of record for ATO. AGT just gets a copy.
//
// API stability posture: AGT's public surface is still 1.x-pre. We code
// against the documented event-emission interface and gate the
// concrete HTTP/SDK client behind a build tag (`agt_microsoft`) so
// default `go build` doesn't pull in Microsoft's Go SDK.
//
// Compliance posture:
//   - NIST AI RMF GOVERN-1.4 (multiple oversight surfaces)
//   - EO 14110 governance interoperability
//   - OWASP LLM Top 10 (LLM02 -- governance signal proliferation)
//
// Per docs/internal/PATH-FORWARD-2026-05-17.md Phase 3 Day 78-83 plan.
package interop

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// AGTSubmission is one governance event auspex emits to AGT. Shape is
// drawn from AGT's published "AgentDecisionEvent" schema (v1.x).
type AGTSubmission struct {
	// EngagementID is auspex's stable identifier for the campaign.
	// Maps to AGT's "session_id" field.
	EngagementID string `json:"engagement_id"`

	// AgentID names the auspex agent emitting the decision (strategist,
	// mercury, executor, orchestrator). AGT uses this for per-agent
	// metric rollups.
	AgentID string `json:"agent_id"`

	// DecisionKind is the auspex chain entry's Kind field, e.g.
	// "check_result", "tool_invocation", "amendment_proposed". AGT's
	// "decision_type" enum is more constrained; we let the adapter
	// translate via decisionKindMap.
	DecisionKind string `json:"decision_kind"`

	// Outcome -- auspex's gate Outcome (allow/refuse/escalate/record).
	// AGT consumes the lowercase string verbatim.
	Outcome string `json:"outcome"`

	// PolicyHash is the SHA-256 of the active signet policy at decision
	// time. AGT auditors cross-reference against their own policy
	// registry to confirm the decision was evaluated under a known
	// policy version.
	PolicyHash string `json:"policy_hash,omitempty"`

	// HMACDigest is the auspex chain entry's this_hmac. Lets a
	// downstream AGT auditor pull the corresponding chain entry by
	// hash and verify against the auspex side.
	HMACDigest string `json:"hmac_digest,omitempty"`

	// Detail is structured context (target, tool, policy version, etc.)
	// passed through to AGT's event-detail blob.
	Detail map[string]any `json:"detail,omitempty"`

	// EmittedAt is the wall-clock time auspex emitted the submission.
	// AGT correlates against its own ingestion clock for skew detection.
	EmittedAt time.Time `json:"emitted_at"`
}

// AGTAcknowledgement is AGT's response to a submission. Status is
// "accepted" on the happy path; "rejected" if AGT's own policy refused
// (e.g., the engagement falls outside AGT's authorized scope). The
// adapter records both outcomes back into the auspex chain so the
// dual-governance posture is itself auditable.
type AGTAcknowledgement struct {
	Status         string    `json:"status"` // "accepted" | "rejected" | "queued"
	AGTSessionID   string    `json:"agt_session_id,omitempty"`
	AGTEventID     string    `json:"agt_event_id,omitempty"`
	RejectReason   string    `json:"reject_reason,omitempty"`
	AcknowledgedAt time.Time `json:"acknowledged_at"`
}

// AGTClient is the transport-level interface. Tests inject a stub;
// production uses the concrete HTTP client gated behind build tag.
type AGTClient interface {
	// Submit emits a single AgentDecisionEvent to AGT. Implementations
	// are responsible for transport retries; the adapter assumes one
	// call per logical decision (no batching at this layer).
	Submit(ctx context.Context, ev AGTSubmission) (*AGTAcknowledgement, error)

	// HealthCheck confirms the AGT endpoint is reachable + reports its
	// version + auth posture. The adapter calls this on startup so an
	// unreachable AGT surface fails-fast rather than silently dropping
	// every event.
	HealthCheck(ctx context.Context) (*AGTHealth, error)
}

// AGTHealth is the response shape from AGT's GET /v1/health endpoint.
type AGTHealth struct {
	Status       string `json:"status"` // "ok" | "degraded"
	AGTVersion   string `json:"agt_version"`
	AuthRequired bool   `json:"auth_required"`
}

// Errors returned by the adapter.
var (
	ErrAGTNotConfigured  = errors.New("agt: client not configured")
	ErrAGTRejected       = errors.New("agt: submission rejected by AGT policy")
	ErrAGTHealthDegraded = errors.New("agt: health check returned degraded")
)

// AGTAdapter is the auspex-side facade. Wraps an AGTClient, owns the
// queue of in-flight submissions, exposes a single Submit call.
//
// v0.6 posture: synchronous Submit. v0.7 plan adds an internal queue
// + background worker so submission latency doesn't block the auspex
// chain's hot path.
type AGTAdapter struct {
	client AGTClient

	mu    sync.RWMutex
	stats AGTStats
}

// AGTStats accumulates per-adapter counters for operator-facing
// `auspex-control health` output + Prometheus scraping.
type AGTStats struct {
	Submitted int64 `json:"submitted"`
	Accepted  int64 `json:"accepted"`
	Rejected  int64 `json:"rejected"`
	Queued    int64 `json:"queued"`
	Failed    int64 `json:"failed"`
}

// NewAGTAdapter constructs the adapter. nil client returns
// ErrAGTNotConfigured -- callers should treat AGT-emission as best-
// effort + fall back to auspex-chain-only when AGT is offline.
func NewAGTAdapter(client AGTClient) (*AGTAdapter, error) {
	if client == nil {
		return nil, ErrAGTNotConfigured
	}
	return &AGTAdapter{client: client}, nil
}

// HealthCheck delegates to the underlying client + returns a structured
// error if AGT is degraded. Operators call this on startup so an
// unreachable AGT surface fails the control-plane bring-up cleanly.
func (a *AGTAdapter) HealthCheck(ctx context.Context) (*AGTHealth, error) {
	h, err := a.client.HealthCheck(ctx)
	if err != nil {
		return nil, fmt.Errorf("agt health: %w", err)
	}
	if h.Status != "ok" {
		return h, fmt.Errorf("%w: %s", ErrAGTHealthDegraded, h.Status)
	}
	return h, nil
}

// Submit emits one governance event to AGT. Bumps per-adapter stats
// counters atomically so a parallel control-plane stays correct.
//
// Returns AGT's acknowledgement on accepted/queued; returns the rejected
// acknowledgement wrapped in ErrAGTRejected on policy refusal so the
// caller can surface the AGT-side reason into the auspex chain.
func (a *AGTAdapter) Submit(ctx context.Context, ev AGTSubmission) (*AGTAcknowledgement, error) {
	if ev.EmittedAt.IsZero() {
		ev.EmittedAt = time.Now().UTC()
	}
	a.bump(func(s *AGTStats) { s.Submitted++ })

	ack, err := a.client.Submit(ctx, ev)
	if err != nil {
		a.bump(func(s *AGTStats) { s.Failed++ })
		return nil, fmt.Errorf("agt submit: %w", err)
	}
	switch ack.Status {
	case "accepted":
		a.bump(func(s *AGTStats) { s.Accepted++ })
		return ack, nil
	case "queued":
		a.bump(func(s *AGTStats) { s.Queued++ })
		return ack, nil
	case "rejected":
		a.bump(func(s *AGTStats) { s.Rejected++ })
		return ack, fmt.Errorf("%w: %s", ErrAGTRejected, ack.RejectReason)
	default:
		a.bump(func(s *AGTStats) { s.Failed++ })
		return ack, fmt.Errorf("agt: unknown ack status %q", ack.Status)
	}
}

// Stats returns a snapshot of the per-adapter counters.
func (a *AGTAdapter) Stats() AGTStats {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.stats
}

// bump applies f to the stats struct under the write lock. Keeping the
// mutation pattern centralized makes the per-counter increment safe
// without scattering Lock/Unlock at every call site.
func (a *AGTAdapter) bump(f func(*AGTStats)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(&a.stats)
}

// MakeSubmission is a convenience constructor that maps an auspex audit
// entry into an AGTSubmission. The chain-emission code path calls this
// after appending to the chain so the same data flows to both surfaces
// without duplicating field-mapping logic.
func MakeSubmission(engagementID, agentID, kind, outcome, policyHash, hmacDigest string, detail map[string]any) AGTSubmission {
	return AGTSubmission{
		EngagementID: engagementID,
		AgentID:      agentID,
		DecisionKind: kind,
		Outcome:      outcome,
		PolicyHash:   policyHash,
		HMACDigest:   hmacDigest,
		Detail:       detail,
		EmittedAt:    time.Now().UTC(),
	}
}
