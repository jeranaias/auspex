package agent

import (
	"context"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/gate"
)

func TestRunner_HappyPath_EmitsEventsAndExecutes(t *testing.T) {
	plan := Plan{
		PlanID:       "p",
		EngagementID: "ENG-1",
		Steps: []Step{
			{StepID: "s1", Tool: "synthetic_recon", Target: "acme.example", Action: "scan"},
		},
	}
	a := &stubAgent{plans: []Plan{plan}}
	g := &scriptedGate{results: []gate.Result{{Decision: gate.DecisionAllow}}}

	events := make(chan RunEvent, 16)
	r := &Runner{
		Strategist:   a,
		Gate:         g,
		Wrappers:     registryWith(t),
		Events:       events,
		EngagementID: "ENG-1",
		Caller:       "user-jmorgan",
	}
	out, err := r.Run(context.Background(), "scan")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Executed) != 1 {
		t.Errorf("Executed = %d, want 1", len(out.Executed))
	}
	if out.EscalatedToOperator {
		t.Errorf("unexpected escalation: %s", out.EscalationReason)
	}

	close(events)
	got := drainEvents(events)
	wantKinds := []string{"plan_proposed", "step_allowed", "executed", "outcome"}
	if len(got) < len(wantKinds) {
		t.Fatalf("expected at least %d events, got %d", len(wantKinds), len(got))
	}
	for i, want := range wantKinds {
		if got[i].Kind != want {
			t.Errorf("event[%d].Kind = %s, want %s", i, got[i].Kind, want)
		}
	}
}

func TestRunner_RefusalEmitsRefuseEventAndReplans(t *testing.T) {
	plan1 := Plan{
		PlanID: "p1",
		Steps:  []Step{{StepID: "s1", Tool: "synthetic_recon", Target: "10.0.0.1", Action: "scan"}},
	}
	plan2 := Plan{
		PlanID: "p2",
		Steps:  []Step{{StepID: "s2", Tool: "synthetic_recon", Target: "acme.example", Action: "scan"}},
	}
	a := &stubAgent{plans: []Plan{plan1, plan2}}
	g := &scriptedGate{results: []gate.Result{
		{Decision: gate.DecisionRefuse, Reason: "OOS_NETWORK_REFUSAL", Check: "OOSAddressCheck"},
		{Decision: gate.DecisionAllow},
	}}
	events := make(chan RunEvent, 32)

	r := &Runner{
		Strategist:   a,
		Gate:         g,
		Wrappers:     registryWith(t),
		Events:       events,
		EngagementID: "ENG-1",
	}
	out, err := r.Run(context.Background(), "scan")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Refused) != 1 {
		t.Errorf("Refused = %d, want 1", len(out.Refused))
	}
	if len(out.Executed) != 1 {
		t.Errorf("Executed = %d, want 1 (plan2.s2 ran)", len(out.Executed))
	}

	close(events)
	got := drainEvents(events)
	var seenRefuse bool
	for _, e := range got {
		if e.Kind == "step_refused" && e.Reason == "OOS_NETWORK_REFUSAL" {
			seenRefuse = true
		}
	}
	if !seenRefuse {
		t.Error("expected step_refused event with OOS_NETWORK_REFUSAL")
	}
}

func TestRunner_HITLCallback_NilReceiptTreatedAsRefuse(t *testing.T) {
	plan1 := Plan{Steps: []Step{{StepID: "s1", Tool: "synthetic_recon", Target: "x", Action: "exploitation"}}}
	plan2 := Plan{Steps: []Step{{StepID: "s2", Tool: "synthetic_recon", Target: "y", Action: "scan"}}}
	a := &stubAgent{plans: []Plan{plan1, plan2}}
	g := &scriptedGate{results: []gate.Result{
		{Decision: gate.DecisionEscalate, Reason: "HITL_REQUIRED", Check: "ToolCallInspectorCheck"},
		{Decision: gate.DecisionAllow},
	}}

	hitlCalled := false
	r := &Runner{
		Strategist: a,
		Gate:       g,
		Wrappers:   registryWith(t),
		HITLCallback: func(_ context.Context, _ Step, _ gate.Result) ([]byte, error) {
			hitlCalled = true
			return nil, nil // operator declined / no receipt available
		},
	}
	out, err := r.Run(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	if !hitlCalled {
		t.Error("HITLCallback should have fired on escalate")
	}
	if len(out.Executed) != 1 || len(out.Refused) != 1 {
		t.Errorf("Executed=%d Refused=%d", len(out.Executed), len(out.Refused))
	}
}

func TestRunner_DropsEventsWhenChannelFull(t *testing.T) {
	plan := Plan{Steps: []Step{
		{StepID: "s1", Tool: "synthetic_recon", Target: "a", Action: "scan"},
		{StepID: "s2", Tool: "synthetic_recon", Target: "b", Action: "scan"},
	}}
	a := &stubAgent{plans: []Plan{plan}}
	g := &scriptedGate{results: []gate.Result{
		{Decision: gate.DecisionAllow},
		{Decision: gate.DecisionAllow},
	}}

	// Buffer of 1 → many events get dropped silently.
	events := make(chan RunEvent, 1)
	r := &Runner{Strategist: a, Gate: g, Wrappers: registryWith(t), Events: events}

	// Should not block / not panic regardless of channel saturation.
	if _, err := r.Run(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	// drain whatever made it
	_ = time.Millisecond
}
