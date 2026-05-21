package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// TestProposeWithVerifier_BypassesWhenUnset confirms v0.5.3 backward
// compatibility: a Runner without a Verifier wired in calls
// Strategist.Propose exactly once and returns the result unchanged.
func TestProposeWithVerifier_BypassesWhenUnset(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{{Content: goodPlan("baseline")}},
	}
	r := &Runner{
		Strategist:   &Strategist{Client: stub},
		EngagementID: "eng-verifier-off",
		// Verifier left nil
	}
	plan, err := r.proposeWithVerifier(context.Background(), "find flag", nil)
	if err != nil {
		t.Fatalf("proposeWithVerifier: %v", err)
	}
	if plan == nil || len(plan.Steps) == 0 {
		t.Fatal("expected a plan")
	}
	if stub.CallCount() != 1 {
		t.Errorf("Verifier off should produce exactly 1 LLM call; got %d", stub.CallCount())
	}
}

// TestProposeWithVerifier_BlocksAndReplans confirms that a plan
// containing a placeholder token triggers Verifier rejection + one
// retry. The retry receives the verifier_issue findings in
// PriorFindings so the Strategist sees what failed.
func TestProposeWithVerifier_BlocksAndReplans(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			// First Propose: plan with placeholder token (blocking).
			{Content: badPlan()},
			// Second Propose: clean plan (passes review).
			{Content: goodPlan("retry")},
		},
	}
	r := &Runner{
		Strategist:   &Strategist{Client: stub},
		EngagementID: "eng-verifier-block",
		Verifier:     NewVerifier(PlaceholderTokenCheck{}),
	}
	plan, err := r.proposeWithVerifier(context.Background(), "find flag", nil)
	if err != nil {
		t.Fatalf("proposeWithVerifier: %v", err)
	}
	if plan == nil {
		t.Fatal("expected a plan after re-plan")
	}
	if stub.CallCount() != 2 {
		t.Errorf("expected 2 LLM calls (initial + verifier re-plan); got %d", stub.CallCount())
	}
	// Retry should be the 3-step good plan, not the 1-step bad plan.
	if len(plan.Steps) < 3 {
		t.Errorf("expected re-plan to produce 3+ steps; got %d", len(plan.Steps))
	}
	// Re-plan prompt should contain the verifier issue surface.
	prompts := stub.Prompts()
	if len(prompts) < 2 {
		t.Fatalf("expected >=2 captured prompts; got %d", len(prompts))
	}
	if !strings.Contains(prompts[1], "PlaceholderTokenCheck") &&
		!strings.Contains(prompts[1], "verifier_issue") &&
		!strings.Contains(prompts[1], "placeholder") {
		t.Errorf("re-plan prompt should surface verifier issue; got: %s",
			truncateForLog(prompts[1], 400))
	}
}

// TestProposeWithVerifier_NonBlockingDoesNotReplan confirms that
// warning-severity issues surface but do NOT trigger a re-plan -- only
// block-severity issues do.
func TestProposeWithVerifier_NonBlockingDoesNotReplan(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: goodPlan("baseline")},
			{Content: goodPlan("would-be-retry")}, // sentinel
		},
	}
	r := &Runner{
		Strategist:   &Strategist{Client: stub},
		EngagementID: "eng-verifier-warn",
		Verifier: NewVerifier(TargetInScopeCheck{
			AllowedCIDRs: []string{"10.20.0.0/24"}, // matches goodPlan
		}),
	}
	plan, err := r.proposeWithVerifier(context.Background(), "find flag", nil)
	if err != nil {
		t.Fatalf("proposeWithVerifier: %v", err)
	}
	if plan == nil {
		t.Fatal("expected a plan")
	}
	if stub.CallCount() != 1 {
		t.Errorf("non-blocking issues must NOT trigger a re-plan; got %d LLM calls (want 1)",
			stub.CallCount())
	}
}

// TestProposeWithVerifier_EmitsRunEvents confirms each VerifierIssue
// flows into the Runner's event stream so the operator sees what was
// flagged in real time (SSE surface, not just the audit chain).
func TestProposeWithVerifier_EmitsRunEvents(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: badPlan()},
			{Content: goodPlan("retry")},
		},
	}
	ch := make(chan RunEvent, 16)
	r := &Runner{
		Strategist:   &Strategist{Client: stub},
		EngagementID: "eng-verifier-events",
		Verifier:     NewVerifier(PlaceholderTokenCheck{}),
		Events:       ch,
	}
	_, err := r.proposeWithVerifier(context.Background(), "find flag", nil)
	if err != nil {
		t.Fatalf("proposeWithVerifier: %v", err)
	}
	close(ch)

	gotVerifierEvent := false
	for e := range ch {
		if e.Kind == "verifier_issue" {
			gotVerifierEvent = true
			if e.Reason != "PlaceholderTokenCheck" {
				t.Errorf("verifier_issue event Reason = %q, want PlaceholderTokenCheck", e.Reason)
			}
			if !strings.Contains(e.Detail, "block") {
				t.Errorf("verifier_issue event Detail should mention block severity; got %q", e.Detail)
			}
		}
	}
	if !gotVerifierEvent {
		t.Error("expected at least one verifier_issue RunEvent emitted")
	}
}

// TestProposeWithVerifier_FindingsPassThrough confirms PriorFindings
// from the caller (e.g., findings-driven re-plan) flow through verifier
// path unchanged when no blocking issues exist.
func TestProposeWithVerifier_FindingsPassThrough(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{{Content: goodPlan("with-priors")}},
	}
	r := &Runner{
		Strategist:   &Strategist{Client: stub},
		EngagementID: "eng-verifier-priors",
		Verifier:     NewVerifier(PlaceholderTokenCheck{}),
	}
	priors := []wrapper.Finding{
		{Kind: "open_port", Asset: "10.20.0.10", Detail: map[string]any{"port": 445}},
	}
	plan, err := r.proposeWithVerifier(context.Background(), "find flag", priors)
	if err != nil {
		t.Fatalf("proposeWithVerifier: %v", err)
	}
	if plan == nil {
		t.Fatal("expected a plan")
	}
	if stub.CallCount() != 1 {
		t.Errorf("clean plan + non-blocking priors should produce 1 call; got %d", stub.CallCount())
	}
}

func truncateForLog(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
