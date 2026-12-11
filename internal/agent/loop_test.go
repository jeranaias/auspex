package agent

import (
	"context"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// stubAgent is a deterministic Agent for loop tests. ProposeFn and
// CritiqueFn are scripted; the test asserts on what flowed through.
type stubAgent struct {
	name        string
	plans       []Plan
	planIndex   int
	critiqueLog []CritiqueInput
}

func (a *stubAgent) Name() string { return a.name }

func (a *stubAgent) Propose(ctx context.Context, in ProposeInput) (*Plan, error) {
	if a.planIndex >= len(a.plans) {
		// Out of scripted plans: signal escalate by returning empty.
		return &Plan{PlanID: "empty", EngagementID: in.EngagementID}, nil
	}
	p := a.plans[a.planIndex]
	a.planIndex++
	return &p, nil
}

func (a *stubAgent) Critique(ctx context.Context, in CritiqueInput) (*Plan, error) {
	a.critiqueLog = append(a.critiqueLog, in)
	return a.Propose(ctx, ProposeInput{
		EngagementID:   in.EngagementID,
		Goal:           in.Goal,
		PriorPlan:      in.PriorPlan,
		PriorCritiques: in.PriorCritiques,
	})
}

// scriptedGate returns scripted Results in order.
type scriptedGate struct {
	results []gate.Result
	idx     int
	calls   []gate.Request
}

func (g *scriptedGate) Evaluate(r gate.Request) gate.Result {
	g.calls = append(g.calls, r)
	if g.idx >= len(g.results) {
		return gate.Result{Decision: gate.DecisionAllow, Check: "default", Reason: "DEFAULT"}
	}
	out := g.results[g.idx]
	g.idx++
	return out
}

func registryWith(t *testing.T) *wrapper.Registry {
	t.Helper()
	r := wrapper.NewRegistry()
	if err := r.Register(wrapper.SyntheticReconWrapper{}); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLoop_AllowAllExecutesAllSteps(t *testing.T) {
	plan := Plan{
		PlanID:       "plan-1",
		EngagementID: "ENG-1",
		Steps: []Step{
			{StepID: "s1", Tool: "synthetic_recon", Target: "acme.example", Action: "scan"},
			{StepID: "s2", Tool: "synthetic_recon", Target: "api.acme.example", Action: "scan"},
		},
		CreatedAt: time.Now(),
		AgentName: "test",
	}
	a := &stubAgent{name: "test", plans: []Plan{plan}}
	g := &scriptedGate{results: []gate.Result{
		{Decision: gate.DecisionAllow},
		{Decision: gate.DecisionAllow},
	}}

	loop, err := NewLoop(LoopConfig{
		Agent:        a,
		Gate:         g,
		Wrappers:     registryWith(t),
		EngagementID: "ENG-1",
		Caller:       "user-jmorgan",
	})
	if err != nil {
		t.Fatal(err)
	}

	out, err := loop.Run(context.Background(), "find services")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(out.Executed) != 2 {
		t.Fatalf("Executed = %d, want 2", len(out.Executed))
	}
	if out.EscalatedToOperator {
		t.Errorf("unexpected escalation: %s", out.EscalationReason)
	}
	if len(out.Refused) != 0 {
		t.Errorf("unexpected refusals: %v", out.Refused)
	}
}

func TestLoop_RefuseTriggersReplan(t *testing.T) {
	plan1 := Plan{
		PlanID:       "plan-1",
		EngagementID: "ENG-1",
		Steps: []Step{
			{StepID: "s1", Tool: "synthetic_recon", Target: "10.0.0.1", Action: "scan"},
		},
	}
	plan2 := Plan{
		PlanID:       "plan-2",
		EngagementID: "ENG-1",
		Steps: []Step{
			{StepID: "s2", Tool: "synthetic_recon", Target: "acme.example", Action: "scan"},
		},
	}
	a := &stubAgent{name: "test", plans: []Plan{plan1, plan2}}
	g := &scriptedGate{results: []gate.Result{
		{Decision: gate.DecisionRefuse, Reason: "OOS_NETWORK_REFUSAL", Check: "OOSAddressCheck"},
		{Decision: gate.DecisionAllow}, // plan2 step allowed
	}}

	loop, _ := NewLoop(LoopConfig{
		Agent:        a,
		Gate:         g,
		Wrappers:     registryWith(t),
		EngagementID: "ENG-1",
		Caller:       "user-jmorgan",
	})
	out, err := loop.Run(context.Background(), "find services")
	if err != nil {
		t.Fatal(err)
	}
	if out.EscalatedToOperator {
		t.Fatalf("unexpected escalation: %s", out.EscalationReason)
	}
	if len(out.Executed) != 1 {
		t.Errorf("Executed = %d, want 1 (plan2.s2)", len(out.Executed))
	}
	if len(out.Refused) != 1 {
		t.Errorf("Refused = %d, want 1", len(out.Refused))
	}
	if out.Refused[0].Reason != "OOS_NETWORK_REFUSAL" {
		t.Errorf("Refusal Reason = %s", out.Refused[0].Reason)
	}
	// Critique was invoked exactly once (plan1 → plan2).
	if len(a.critiqueLog) != 1 {
		t.Errorf("Critique calls = %d, want 1", len(a.critiqueLog))
	}
}

func TestLoop_MaxReplansExhaustionEscalates(t *testing.T) {
	// Every plan refuses. Loop exhausts MaxReplans and escalates.
	mkPlan := func(n int) Plan {
		return Plan{
			PlanID: "p" + string(rune('0'+n)),
			Steps:  []Step{{StepID: "s", Tool: "synthetic_recon", Target: "x"}},
		}
	}
	a := &stubAgent{plans: []Plan{mkPlan(1), mkPlan(2), mkPlan(3), mkPlan(4)}}
	g := &scriptedGate{results: []gate.Result{
		{Decision: gate.DecisionRefuse, Reason: "R1"},
		{Decision: gate.DecisionRefuse, Reason: "R2"},
		{Decision: gate.DecisionRefuse, Reason: "R3"},
		{Decision: gate.DecisionRefuse, Reason: "R4"},
	}}

	loop, _ := NewLoop(LoopConfig{
		Agent:      a,
		Gate:       g,
		Wrappers:   registryWith(t),
		MaxReplans: 2,
	})
	out, err := loop.Run(context.Background(), "find services")
	if err != nil {
		t.Fatal(err)
	}
	if !out.EscalatedToOperator {
		t.Fatal("expected escalation after MaxReplans exhausted")
	}
	if len(out.Refused) != 3 { // initial + 2 re-plans
		t.Errorf("Refused = %d, want 3", len(out.Refused))
	}
}

func TestLoop_EmptyPlanEscalatesImmediately(t *testing.T) {
	a := &stubAgent{plans: []Plan{{PlanID: "empty"}}}
	g := &scriptedGate{}
	loop, _ := NewLoop(LoopConfig{
		Agent:    a,
		Gate:     g,
		Wrappers: registryWith(t),
	})
	out, err := loop.Run(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	if !out.EscalatedToOperator {
		t.Error("empty plan should escalate")
	}
	if out.EscalationReason == "" {
		t.Error("missing EscalationReason")
	}
}

func TestLoop_ToGateRequestPullsWrapperDescriptors(t *testing.T) {
	a := &stubAgent{plans: []Plan{
		{PlanID: "p", Steps: []Step{
			{StepID: "s1", Tool: "synthetic_recon", Target: "acme.example", Action: "scan"},
		}},
	}}
	g := &scriptedGate{results: []gate.Result{{Decision: gate.DecisionAllow}}}

	loop, _ := NewLoop(LoopConfig{
		Agent:           a,
		Gate:            g,
		Wrappers:        registryWith(t),
		Classification:  "UNCLASS//FOUO",
		CallerClearance: "UNCLASS//FOUO",
	})
	if _, err := loop.Run(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if len(g.calls) != 1 {
		t.Fatalf("gate calls = %d", len(g.calls))
	}
	req := g.calls[0]
	// Wrapper-derived defaults populated.
	if req.RiskTier == "" || req.Category == "" {
		t.Errorf("wrapper-derived RiskTier/Category not populated: %+v", req)
	}
	// Engagement context propagated.
	if req.Classification != "UNCLASS//FOUO" {
		t.Errorf("Classification = %s", req.Classification)
	}
}
