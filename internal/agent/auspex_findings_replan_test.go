package agent

import (
	"context"
	"testing"

	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// findingsAwareStub captures every ProposeInput so the test can
// assert that PriorFindings is populated on the second call.
type findingsAwareStub struct {
	plans      []Plan
	planIndex  int
	proposeLog []ProposeInput
}

func (a *findingsAwareStub) Name() string { return "findings-aware-stub" }

func (a *findingsAwareStub) Propose(_ context.Context, in ProposeInput) (*Plan, error) {
	a.proposeLog = append(a.proposeLog, in)
	if a.planIndex >= len(a.plans) {
		return &Plan{PlanID: "exhausted", EngagementID: in.EngagementID}, nil
	}
	p := a.plans[a.planIndex]
	a.planIndex++
	return &p, nil
}

func (a *findingsAwareStub) Critique(ctx context.Context, in CritiqueInput) (*Plan, error) {
	return a.Propose(ctx, ProposeInput{
		EngagementID:  in.EngagementID,
		Goal:          in.Goal,
		PriorFindings: in.PriorFindings,
	})
}

// TestRunner_FindingsDrivenReplan_TriggersFollowOnPlan confirms PR
// 7.3 wrapper-to-wrapper handoff: when a plan completes with new
// findings AND the cap allows, Strategist is re-invoked with
// PriorFindings populated and the resulting plan executes.
func TestRunner_FindingsDrivenReplan_TriggersFollowOnPlan(t *testing.T) {
	plan1 := Plan{
		PlanID:       "p1",
		EngagementID: "ENG-RP",
		Steps: []Step{
			{StepID: "s1", Tool: "synthetic_recon", Target: "first.example", Action: "scan", Rationale: "initial recon"},
		},
	}
	plan2 := Plan{
		PlanID:       "p2",
		EngagementID: "ENG-RP",
		Steps: []Step{
			{StepID: "s2", Tool: "synthetic_recon", Target: "followon.example", Action: "scan", Rationale: "follow-on after findings"},
		},
	}
	a := &findingsAwareStub{plans: []Plan{plan1, plan2}}
	g := &scriptedGate{results: []gate.Result{
		{Decision: gate.DecisionAllow},
		{Decision: gate.DecisionAllow},
	}}

	r := &Runner{
		Strategist:   a,
		Gate:         g,
		Wrappers:     registryWith(t),
		EngagementID: "ENG-RP",
		Caller:       "test",
	}
	out, err := r.Run(context.Background(), "scan everything")
	if err != nil {
		t.Fatal(err)
	}

	if len(out.Executed) != 2 {
		t.Fatalf("Executed=%d, want 2 (plan1.s1 + plan2.s2 from findings-driven re-plan)", len(out.Executed))
	}
	if out.Executed[0].Step.Target != "first.example" {
		t.Errorf("first executed step target=%s, want first.example", out.Executed[0].Step.Target)
	}
	if out.Executed[1].Step.Target != "followon.example" {
		t.Errorf("second executed step target=%s, want followon.example", out.Executed[1].Step.Target)
	}

	// Confirm Strategist saw findings on the SECOND Propose.
	if len(a.proposeLog) < 2 {
		t.Fatalf("proposeLog=%d, want >=2 (initial + findings-driven)", len(a.proposeLog))
	}
	if len(a.proposeLog[0].PriorFindings) != 0 {
		t.Errorf("first Propose should have no PriorFindings, got %d", len(a.proposeLog[0].PriorFindings))
	}
	if len(a.proposeLog[1].PriorFindings) == 0 {
		t.Errorf("second Propose should have PriorFindings populated; got 0")
	}
}

// TestRunner_FindingsDrivenReplan_DisabledByNegativeCap confirms that
// setting MaxFindingDrivenReplans = -1 reverts to v0.2 single-plan
// behavior (no findings-driven re-plan).
func TestRunner_FindingsDrivenReplan_DisabledByNegativeCap(t *testing.T) {
	plan1 := Plan{
		PlanID:       "p1",
		EngagementID: "ENG-DISABLED",
		Steps:        []Step{{StepID: "s1", Tool: "synthetic_recon", Target: "x.example", Action: "scan"}},
	}
	plan2 := Plan{
		PlanID:       "p2",
		EngagementID: "ENG-DISABLED",
		Steps:        []Step{{StepID: "s2", Tool: "synthetic_recon", Target: "y.example", Action: "scan"}},
	}
	a := &findingsAwareStub{plans: []Plan{plan1, plan2}}
	g := &scriptedGate{results: []gate.Result{{Decision: gate.DecisionAllow}}}

	r := &Runner{
		Strategist:              a,
		Gate:                    g,
		Wrappers:                registryWith(t),
		EngagementID:            "ENG-DISABLED",
		MaxFindingDrivenReplans: -1, // disabled
	}
	out, err := r.Run(context.Background(), "scan")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Executed) != 1 {
		t.Errorf("Executed=%d, want 1 (re-plan disabled)", len(out.Executed))
	}
	if len(a.proposeLog) != 1 {
		t.Errorf("proposeLog=%d, want 1 (no follow-on Propose when disabled)", len(a.proposeLog))
	}
}

// TestRunner_FindingsDrivenReplan_HonorsCap confirms the cap prevents
// runaway re-plan chains.
func TestRunner_FindingsDrivenReplan_HonorsCap(t *testing.T) {
	mkplan := func(i int) Plan {
		return Plan{
			Steps: []Step{
				{StepID: "s", Tool: "synthetic_recon",
					Target: "t.example", Action: "scan"},
			},
		}
	}
	a := &findingsAwareStub{plans: []Plan{mkplan(1), mkplan(2), mkplan(3), mkplan(4), mkplan(5), mkplan(6)}}
	g := &scriptedGate{}

	r := &Runner{
		Strategist:              a,
		Gate:                    g,
		Wrappers:                registryWith(t),
		EngagementID:            "ENG-CAP",
		MaxFindingDrivenReplans: 2, // allow at most 2 follow-on plans
	}
	out, err := r.Run(context.Background(), "scan")
	if err != nil {
		t.Fatal(err)
	}
	// initial + 2 re-plans = 3 plans = 3 executed steps
	if len(out.Executed) != 3 {
		t.Errorf("Executed=%d, want 3 (initial + 2 findings-driven re-plans)", len(out.Executed))
	}
}

// Compile-time assertion: collectFindings is reachable from this
// test file; future regression-detection of removal.
var _ = func() []wrapper.Finding { return collectFindings(nil) }
