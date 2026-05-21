// Package agent implements the auspex agent layer.
//
// The agent layer is the substrate where LLM-proposed actions meet
// the gate. Strategist proposes a Plan; the loop in this package
// turns each Step into a gate Evaluate call; on allow the Step
// runs through a wrapper, on refuse the loop surfaces a Critique
// back to the proposer for re-planning. The whole point of putting
// agents BEHIND the gate (rather than in front of it) is that no
// model output ever reaches a wrapper without a deterministic
// policy check confirming scope, classification, time, and ROE.
//
// This file defines the type system. internal/agent/loop.go is the
// loop. Specific agents (Strategist, Auspex, Mercury) land in PRs
// 4.3–4.5 once the core shape is in place.
package agent

import (
	"context"
	"time"

	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// Agent is the interface a planner agent implements. The shape is
// minimal: Propose takes engagement context and produces a Plan;
// Critique receives gate refusals and emits a refined Plan (or
// EscalateToOperator on exhaustion).
//
// Production agents (Strategist) wrap an LLM call. Tests inject a
// deterministic stub via the same interface.
type Agent interface {
	// Name identifies the agent in audit entries. e.g., "strategist".
	Name() string

	// Propose returns a Plan addressing the given Goal under the
	// engagement's policy envelope. Implementations must NOT call
	// the gate themselves — that's the loop's job. Implementations
	// MUST be deterministic given identical inputs (same goal +
	// same prior critiques produces the same Plan); production
	// LLM-backed agents satisfy this via fixed temperature + seed.
	Propose(ctx context.Context, in ProposeInput) (*Plan, error)

	// Critique receives a refused Step and the gate's reason and
	// returns a refined Plan. The original step is removed from the
	// new plan; the agent can substitute a different approach (a
	// passive recon step in place of an active one, a different
	// wrapper, a different target). Returning a Plan with zero
	// Steps signals "escalate to operator."
	Critique(ctx context.Context, in CritiqueInput) (*Plan, error)
}

// ProposeInput is the agent's view of an engagement at planning time.
type ProposeInput struct {
	// EngagementID is the engagement under which the agent is
	// operating. Used for audit cross-reference.
	EngagementID string

	// Goal is the operator's free-form intent (e.g., "discover
	// public-facing services on customer infrastructure"). The
	// agent translates the goal into Steps.
	Goal string

	// PriorPlan is the previous plan if this is a re-propose. nil
	// on the first call.
	PriorPlan *Plan

	// PriorCritiques accumulates refused-step context across the
	// loop. Empty on the first call.
	PriorCritiques []Critique

	// PriorFindings are findings produced by previously-executed
	// steps in this engagement. Empty on the first Propose call;
	// populated when the Runner re-invokes Strategist after a
	// plan completes with new findings (PR 7.3 wrapper-to-wrapper
	// handoff). Strategist uses these to drive follow-on
	// exploration: tech_detection of nginx 1.16 -> propose nuclei
	// with nginx-1.x templates, etc.
	PriorFindings []wrapper.Finding

	// ReflexionBlock is a pre-rendered block of lessons-learned from
	// prior failed attempts on this engagement. v0.6 Agent Lift
	// Round 2: the Runner queries ReflexionBank.Render(engagementID)
	// before each Propose and passes the result here. Empty string
	// means "no prior lessons" (first attempt, no bank wired, or
	// bank has no recorded lessons for this engagement). The
	// Strategist prepends this to the user prompt so the planner
	// sees "what went wrong last time" before drafting the new plan.
	ReflexionBlock string
}

// CritiqueInput is the agent's view when re-planning after a refuse.
type CritiqueInput struct {
	EngagementID   string
	Goal           string
	PriorPlan      *Plan
	RefusedStep    Step
	GateResult     gate.Result
	PriorCritiques []Critique
	PriorFindings  []wrapper.Finding
}

// Plan is an ordered sequence of Steps the agent proposes.
type Plan struct {
	// PlanID identifies this Plan for audit cross-reference.
	PlanID string

	// EngagementID copies in for convenience.
	EngagementID string

	// Steps in execution order. Empty Steps signals "no actions —
	// escalate to operator" (the agent has run out of options).
	Steps []Step

	// CreatedAt stamps when the agent emitted this plan.
	CreatedAt time.Time

	// AgentName is who produced the plan ("strategist").
	AgentName string
}

// Step is a single action proposal: a wrapper invocation against a
// target with parameters. The Loop translates each Step into a gate
// Request, runs Evaluate, and either executes or surfaces a
// Critique.
type Step struct {
	// StepID identifies this Step within the plan.
	StepID string

	// Tool is the wrapper name (must match wrapper.Registry).
	Tool string

	// Target is the asset the wrapper acts on. CIDR / hostname /
	// URL — interpreted per-wrapper.
	Target string

	// Action describes the action class for ROEViolationCheck
	// (scan / social_eng / persistence / exfil / cred_reuse).
	Action string

	// Params are wrapper-specific tuning.
	Params map[string]any

	// Rationale is the agent's free-form justification, surfaced in
	// audit detail and in the operator UI's plan-review view. The
	// gate IGNORES rationale (model output cannot influence
	// authority decisions); rationale is for human comprehension.
	Rationale string
}

// Critique is the loop's record of a refused step. Agents receive a
// list of these on re-propose so they can avoid repeating refused
// approaches.
type Critique struct {
	StepID    string
	Tool      string
	Target    string
	Reason    string // gate's REFUSE reason code
	Check     string // gate's check name
	Detail    string // freeform explanation from gate.Detail
	CreatedAt time.Time
}

// Outcome is the end result of running a plan through the loop.
type Outcome struct {
	// PlanID of the final plan that ran (may differ from the
	// initial plan if the loop re-proposed).
	PlanID string

	// Executed is the ordered list of steps that successfully
	// passed gate AND ran in a wrapper.
	Executed []ExecutedStep

	// Refused is the cumulative critique list across the entire
	// loop run. Useful for the agent run page's transcript view.
	Refused []Critique

	// EscalatedToOperator is true when the loop bailed because the
	// agent could no longer propose a plan with non-zero Steps.
	EscalatedToOperator bool

	// EscalationReason is the human-readable reason ("max
	// re-plans exceeded", "agent returned empty plan", etc.).
	EscalationReason string

	StartedAt   time.Time
	CompletedAt time.Time
}

// ExecutedStep records a step's gate decision plus the wrapper
// invocation that ran. Used by Mercury (PR 4.5) to assemble the
// findings narrative.
type ExecutedStep struct {
	Step         Step
	GateDecision gate.Decision
	GateCheck    string
	InvocationID string
	BundleHash   string
	FindingCount int
	// Findings are the raw wrapper output, retained on the
	// ExecutedStep so the Runner's audit-emit helpers and any
	// findings-driven re-plan path (PR 7.3) can read them
	// without round-tripping through the audit chain.
	Findings    []wrapper.Finding
	StartedAt   time.Time
	CompletedAt time.Time
}
