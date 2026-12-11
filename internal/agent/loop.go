package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// GateEvaluator is the slice of *gate.Gate the loop depends on.
// The real gate satisfies it; tests inject deterministic stubs.
type GateEvaluator interface {
	Evaluate(req gate.Request) gate.Result
}

// LoopConfig wires the loop's dependencies and tunables.
type LoopConfig struct {
	// Agent is the planner. Required.
	Agent Agent

	// Gate is the policy gate to evaluate each Step against. Required.
	Gate GateEvaluator

	// Wrappers is the registry to resolve tool invocations against.
	// Required.
	Wrappers *wrapper.Registry

	// MaxReplans is the upper bound on re-propose attempts before
	// the loop escalates to the operator. Default 3.
	MaxReplans int

	// EngagementID and engagement-state context populate the gate
	// Request fields the AmendmentInFlightCheck (PR 2.5) and other
	// engagement-aware checks need.
	EngagementID        string
	AmendmentPending    bool
	AmendmentProposedAt time.Time
	Classification      string
	CallerClearance     string
	Caller              string
}

// Loop drives the propose → evaluate → execute → critique cycle.
// One Run per Goal. Re-entrancy is not supported — instantiate one
// Loop per agent run.
type Loop struct {
	cfg LoopConfig
}

// NewLoop constructs a Loop. Validates required dependencies.
func NewLoop(cfg LoopConfig) (*Loop, error) {
	if cfg.Agent == nil {
		return nil, errors.New("loop: Agent required")
	}
	if cfg.Gate == nil {
		return nil, errors.New("loop: Gate required")
	}
	if cfg.Wrappers == nil {
		return nil, errors.New("loop: Wrappers required")
	}
	if cfg.MaxReplans <= 0 {
		cfg.MaxReplans = 3
	}
	return &Loop{cfg: cfg}, nil
}

// Run drives the loop for one Goal. Returns an Outcome describing
// what executed and what was refused.
//
// The loop:
//
//  1. Agent.Propose(goal) → Plan
//  2. For each Step in the plan:
//     a. gate.Evaluate(toRequest(step))
//     b. allow → execute via wrapper, record ExecutedStep
//     c. refuse → record Critique, abort iteration, re-propose
//     d. escalate → record as Critique with the escalation reason,
//     treat as refuse (re-plan); the actual operator HITL prompt
//     is the responsibility of the agent CLI / control-plane.
//  3. If a refuse triggered re-propose: Agent.Critique(refused step)
//     → new Plan; loop with the new plan, accumulating critiques.
//  4. After MaxReplans attempts OR an empty plan: emit Outcome with
//     EscalatedToOperator=true.
func (l *Loop) Run(ctx context.Context, goal string) (*Outcome, error) {
	if goal == "" {
		return nil, errors.New("loop: goal required")
	}
	out := &Outcome{StartedAt: time.Now().UTC()}

	plan, err := l.cfg.Agent.Propose(ctx, ProposeInput{
		EngagementID: l.cfg.EngagementID,
		Goal:         goal,
	})
	if err != nil {
		return nil, fmt.Errorf("propose: %w", err)
	}
	if plan == nil {
		return nil, errors.New("loop: agent returned nil plan")
	}

	for attempt := 0; attempt < l.cfg.MaxReplans+1; attempt++ {
		if len(plan.Steps) == 0 {
			out.EscalatedToOperator = true
			out.EscalationReason = "agent returned empty plan"
			break
		}

		var refused *Critique
		var refusedStep Step
		var refusedGateResult gate.Result
		executed := make([]ExecutedStep, 0, len(plan.Steps))

		for _, step := range plan.Steps {
			req := l.toGateRequest(step)
			res := l.cfg.Gate.Evaluate(req)
			if res.Decision != gate.DecisionAllow {
				refusedStep = step
				refusedGateResult = res
				crit := critiqueFromResult(step, res)
				refused = &crit
				out.Refused = append(out.Refused, crit)
				break
			}

			es, execErr := l.executeStep(ctx, step, res)
			if execErr != nil {
				crit := Critique{
					StepID:    step.StepID,
					Tool:      step.Tool,
					Target:    step.Target,
					Reason:    "EXECUTE_FAILED",
					Check:     "Loop",
					Detail:    execErr.Error(),
					CreatedAt: time.Now().UTC(),
				}
				out.Refused = append(out.Refused, crit)
				refusedStep = step
				refusedGateResult = res
				refused = &crit
				break
			}
			executed = append(executed, es)
		}

		out.Executed = append(out.Executed, executed...)
		out.PlanID = plan.PlanID

		if refused == nil {
			// All steps in this plan executed without refuse.
			break
		}

		if attempt == l.cfg.MaxReplans {
			out.EscalatedToOperator = true
			out.EscalationReason = fmt.Sprintf("max re-plans (%d) exceeded; last refusal: %s",
				l.cfg.MaxReplans, refused.Reason)
			break
		}

		newPlan, err := l.cfg.Agent.Critique(ctx, CritiqueInput{
			EngagementID:   l.cfg.EngagementID,
			Goal:           goal,
			PriorPlan:      plan,
			RefusedStep:    refusedStep,
			GateResult:     refusedGateResult,
			PriorCritiques: out.Refused,
		})
		if err != nil {
			out.EscalatedToOperator = true
			out.EscalationReason = "critique error: " + err.Error()
			break
		}
		if newPlan == nil || len(newPlan.Steps) == 0 {
			out.EscalatedToOperator = true
			out.EscalationReason = "agent returned empty plan after critique"
			break
		}
		plan = newPlan
	}

	out.CompletedAt = time.Now().UTC()
	return out, nil
}

// toGateRequest translates a Step into the gate's Request shape,
// merging engagement-level context the agent doesn't know about.
func (l *Loop) toGateRequest(step Step) gate.Request {
	req := gate.Request{
		Target:              step.Target,
		Tool:                step.Tool,
		Action:              step.Action,
		Caller:              l.cfg.Caller,
		Classification:      l.cfg.Classification,
		CallerClearance:     l.cfg.CallerClearance,
		AmendmentPending:    l.cfg.AmendmentPending,
		AmendmentProposedAt: l.cfg.AmendmentProposedAt,
	}
	// Wrapper-derived defaults: if the wrapper exists in the
	// registry, pull category/risk-tier/burn-class so the agent
	// doesn't have to know about them.
	if w, ok := l.cfg.Wrappers.Get(step.Tool); ok {
		req.Category = gate.Category(w.Category())
		req.RiskTier = gate.RiskTier(w.RiskTier())
		req.BurnClass = w.BurnClass()
	}
	return req
}

// executeStep runs the wrapper and packs the result into an
// ExecutedStep record. Errors flow back as Critique (see Run loop).
func (l *Loop) executeStep(ctx context.Context, step Step, gateRes gate.Result) (ExecutedStep, error) {
	w, ok := l.cfg.Wrappers.Get(step.Tool)
	if !ok {
		return ExecutedStep{}, fmt.Errorf("wrapper %q not registered", step.Tool)
	}
	inv := wrapper.Invocation{
		EngagementID: l.cfg.EngagementID,
		InvocationID: step.StepID, // step IDs serve as invocation IDs in the agent loop
		Target:       step.Target,
		Params:       step.Params,
		Operator:     l.cfg.Caller,
	}
	out, err := w.Execute(ctx, inv)
	if err != nil {
		return ExecutedStep{}, err
	}
	return ExecutedStep{
		Step:         step,
		GateDecision: gateRes.Decision,
		GateCheck:    gateRes.Check,
		InvocationID: step.StepID,
		FindingCount: len(out.Findings),
		StartedAt:    out.StartedAt,
		CompletedAt:  out.CompletedAt,
	}, nil
}

// critiqueFromResult builds a Critique from a refused gate result.
func critiqueFromResult(step Step, res gate.Result) Critique {
	detail := ""
	if msg, ok := res.Detail["message"].(string); ok {
		detail = msg
	}
	return Critique{
		StepID:    step.StepID,
		Tool:      step.Tool,
		Target:    step.Target,
		Reason:    res.Reason,
		Check:     res.Check,
		Detail:    detail,
		CreatedAt: time.Now().UTC(),
	}
}
