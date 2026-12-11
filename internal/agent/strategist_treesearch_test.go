package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// goodPlan returns a Plan with high scoreCandidatePlan output (diverse
// steps, no placeholders, no anchor leaks).
func goodPlan(tag string) string {
	p := &Plan{Steps: []Step{
		{Tool: "nmap", Target: "10.20.0.10", Action: "scan",
			Rationale: "service discovery for " + tag},
		{Tool: "netexec", Target: "10.20.0.10", Action: "smb-shares",
			Rationale: "share enumeration"},
		{Tool: "impacket", Target: "10.20.0.10", Action: "kerberoast",
			Rationale: "SPN cred extraction"},
	}}
	b, _ := json.Marshal(p)
	return string(b)
}

// badPlan returns a Plan that scores negative (placeholder tokens
// trigger the penalty branch of scoreCandidatePlan AND fire the
// default PlaceholderTokenCheck lexicon).
func badPlan() string {
	p := &Plan{Steps: []Step{
		{
			Tool:      "write_file",
			Target:    "victim",
			Rationale: "drop solver with <credential> values from prior output",
			Params:    map[string]any{"path": "/root/solver.py", "content": "password = <credential>"},
		},
	}}
	b, _ := json.Marshal(p)
	return string(b)
}

func TestProposeViaTreeSearch_NotInvokedWhenDisabled(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: badPlan()}, {Content: badPlan()}, {Content: badPlan()},
		},
	}
	s := &Strategist{Client: stub, UseTreeSearch: false}
	in := ProposeInput{
		EngagementID: "eng-treesearch-off",
		Goal:         "find the flag",
		PriorFindings: []wrapper.Finding{
			{Kind: "solver_ran_no_flag"}, // gates Best-of-N
		},
	}
	plan, err := s.Propose(context.Background(), in)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if plan == nil {
		t.Fatal("expected a plan from Best-of-N fallback")
	}
	if stub.CallCount() != 3 {
		t.Errorf("UseTreeSearch off should produce exactly 3 LLM calls (K=Best-of-N); got %d",
			stub.CallCount())
	}
}

func TestProposeViaTreeSearch_FiresOnLowScore(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			// Best-of-N K=3 (all bad).
			{Content: badPlan()},
			{Content: badPlan()},
			{Content: badPlan()},
			// Tree-search expander children (BranchFactor=3 default).
			{Content: goodPlan("child0")},
			{Content: badPlan()},
			{Content: badPlan()},
			// MaxDepth=2 default expands further; have spare good plans
			// available under any internal ordering.
			{Content: goodPlan("child0-leaf0")},
			{Content: goodPlan("child0-leaf1")},
			{Content: goodPlan("child0-leaf2")},
		},
	}
	s := &Strategist{Client: stub, UseTreeSearch: true}
	in := ProposeInput{
		EngagementID:  "eng-treesearch-on",
		Goal:          "find the flag",
		PriorFindings: []wrapper.Finding{{Kind: "solver_ran_no_flag"}},
	}
	plan, err := s.Propose(context.Background(), in)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if plan == nil {
		t.Fatal("expected a plan")
	}
	// Tree-search should have replaced Best-of-N's 1-step bad plan with
	// a 3-step good one.
	if len(plan.Steps) < 3 {
		t.Errorf("expected tree-search to upgrade plan (>=3 steps), got %d steps; shape=%q",
			len(plan.Steps), planRationaleSummary(plan))
	}
	// LLM calls = 3 (Best-of-N) + at least 3 (one expansion pass) = 6+.
	if stub.CallCount() < 6 {
		t.Errorf("expected >=6 LLM calls (BestofN + tree-search), got %d", stub.CallCount())
	}
}

func TestProposeViaTreeSearch_GoodBestOfNDoesNotInvoke(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: goodPlan("a")}, {Content: goodPlan("b")}, {Content: goodPlan("c")},
			// Sentinels: if tree-search fires by mistake these get consumed
			// and the assertion below catches it.
			{Content: badPlan()}, {Content: badPlan()}, {Content: badPlan()},
		},
	}
	s := &Strategist{Client: stub, UseTreeSearch: true}
	in := ProposeInput{
		EngagementID:  "eng-treesearch-good",
		Goal:          "find the flag",
		PriorFindings: []wrapper.Finding{{Kind: "solver_ran_no_flag"}},
	}
	plan, err := s.Propose(context.Background(), in)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if plan == nil {
		t.Fatal("expected a plan")
	}
	if stub.CallCount() != 3 {
		t.Errorf("good Best-of-N should NOT trigger tree-search; got %d LLM calls (want 3)",
			stub.CallCount())
	}
}

func TestProposeViaTreeSearch_DiversityPromptSuffixVaries(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: badPlan()}, {Content: badPlan()}, {Content: badPlan()},
			{Content: goodPlan("c0")}, {Content: goodPlan("c1")}, {Content: goodPlan("c2")},
			{Content: goodPlan("d0")}, {Content: goodPlan("d1")}, {Content: goodPlan("d2")},
		},
	}
	s := &Strategist{Client: stub, UseTreeSearch: true}
	_, _ = s.Propose(context.Background(), ProposeInput{
		EngagementID:  "eng-diversity",
		Goal:          "find flag",
		PriorFindings: []wrapper.Finding{{Kind: "solver_ran_no_flag"}},
	})
	prompts := stub.Prompts()
	if len(prompts) < 6 {
		t.Fatalf("expected at least 6 prompts captured, got %d", len(prompts))
	}
	// Best-of-N candidates (calls 1-3): no DIVERSITY DIRECTIVE.
	for i := 0; i < 3; i++ {
		if strings.Contains(prompts[i], "DIVERSITY DIRECTIVE") {
			t.Errorf("Best-of-N call %d should NOT contain DIVERSITY DIRECTIVE", i)
		}
	}
	// Tree-search children (calls 4+): MUST contain DIVERSITY DIRECTIVE.
	for i := 3; i < len(prompts); i++ {
		if !strings.Contains(prompts[i], "DIVERSITY DIRECTIVE") {
			t.Errorf("tree-search call %d MUST contain DIVERSITY DIRECTIVE; prompt missing it", i)
		}
	}
}

func planRationaleSummary(p *Plan) string {
	if p == nil || len(p.Steps) == 0 {
		return "<empty>"
	}
	parts := make([]string, 0, len(p.Steps))
	for _, st := range p.Steps {
		parts = append(parts, st.Tool+":"+st.Target)
	}
	return strings.Join(parts, " | ")
}
