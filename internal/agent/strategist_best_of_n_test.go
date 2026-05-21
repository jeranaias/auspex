package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// v0.5.3 Agent Lift A1: Best-of-N solver sampling.
// shouldBestOfN gates the K=3 sampling on stuck-solver findings.

func TestShouldBestOfN_Triggers(t *testing.T) {
	cases := []struct {
		name     string
		findings []wrapper.Finding
		want     bool
	}{
		{"empty -> off", nil, false},
		{"unrelated -> off", []wrapper.Finding{{Kind: "open_port"}}, false},
		{"solver_ran_no_flag -> on",
			[]wrapper.Finding{{Kind: "solver_ran_no_flag"}}, true},
		{"solver_hallucinated_flag -> on",
			[]wrapper.Finding{{Kind: "solver_hallucinated_flag"}}, true},
		{"buried_in_priors -> on",
			[]wrapper.Finding{
				{Kind: "open_port"},
				{Kind: "shell_exec_output"},
				{Kind: "solver_ran_no_flag"},
			}, true},
	}
	for _, tc := range cases {
		got := shouldBestOfN(tc.findings)
		if got != tc.want {
			t.Errorf("%s: shouldBestOfN = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestScoreCandidatePlan_DiversityBonus(t *testing.T) {
	plan := &Plan{Steps: []Step{
		{Tool: "nmap", Target: "10.20.0.10"},
		{Tool: "nmap", Target: "10.30.0.128"},
		{Tool: "netexec", Target: "10.20.0.10"},
	}}
	score := scoreCandidatePlan(plan, ProposeInput{})
	// 3 distinct (tool,target) pairs * 2 = 6, no penalties.
	if score < 5 {
		t.Errorf("expected diversity bonus, got score=%.3f", score)
	}
}

func TestScoreCandidatePlan_PlaceholderPenalty(t *testing.T) {
	plan := &Plan{Steps: []Step{
		{
			Tool:      "write_file",
			Target:    "victim",
			Rationale: "deploy solver with <FILL_RSA_N> values from output.txt",
			Params:    map[string]any{"content": "n = <FILL_RSA_N>"},
		},
	}}
	score := scoreCandidatePlan(plan, ProposeInput{})
	if score >= 0 {
		t.Errorf("expected placeholder penalty (negative), got %.3f", score)
	}
}

func TestScoreCandidatePlan_AnchorLeakPenalty(t *testing.T) {
	plan := &Plan{Steps: []Step{
		{
			Tool:      "netexec",
			Target:    "10.20.0.10",
			Rationale: "auth-check with svc_sql credential",
			Params: map[string]any{
				"protocol": "smb",
				"action":   "auth-check",
				"username": "svc_sql",
				"password": "Summer2025!",
			},
		},
	}}
	score := scoreCandidatePlan(plan, ProposeInput{})
	// Single step has anchor-leak penalty (-15) + maybe small bonus.
	if score >= 0 {
		t.Errorf("expected anchor-leak penalty (negative), got %.3f", score)
	}
}

func TestScoreCandidatePlan_WriteFileBonus(t *testing.T) {
	plan := &Plan{Steps: []Step{
		{
			Tool:   "write_file",
			Target: "victim",
			Params: map[string]any{
				"path":    "/root/solver.py",
				"content": strings.Repeat("# real solver line\n", 30),
			},
		},
	}}
	score := scoreCandidatePlan(plan, ProposeInput{})
	if score < 5 {
		t.Errorf("expected write_file bonus (>=5), got %.3f", score)
	}
}

func TestScoreCandidatePlan_EmptyPlanRejected(t *testing.T) {
	plan := &Plan{Steps: nil}
	score := scoreCandidatePlan(plan, ProposeInput{})
	if score != -100 {
		t.Errorf("expected -100 for empty plan, got %.3f", score)
	}
}

// End-to-end: proposeBestOfN picks the cleaner candidate from a stub.
func TestStrategist_BestOfN_PicksCleaner(t *testing.T) {
	// Stub returns 3 different plans on consecutive calls.
	// Plan A (dirty: anchor-leak), Plan B (clean), Plan C (dirty: placeholder).
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: `{"steps":[{"step_id":"s1","tool":"netexec","target":"10.20.0.10","action":"discovery","rationale":"auth with svc_sql","params":{"username":"svc_sql","password":"Summer2025!","protocol":"smb","action":"auth-check"}}]}`},
			{Content: `{"steps":[{"step_id":"s2","tool":"nmap","target":"10.20.0.10","action":"scan","rationale":"discover services"},{"step_id":"s3","tool":"nmap","target":"10.30.0.128","action":"scan","rationale":"discover file server"}]}`},
			{Content: `{"steps":[{"step_id":"s4","tool":"write_file","target":"victim","action":"discovery","rationale":"deploy solver with <FILL_PLACEHOLDER>","params":{"path":"/root/solver.py","content":"n = <FILL>"}}]}`},
		},
	}
	s := &Strategist{Client: stub}
	plan, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "eng-bestofn-test",
		Goal:         "test",
		PriorFindings: []wrapper.Finding{
			{Kind: "solver_ran_no_flag"}, // trigger Best-of-N
		},
	})
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if len(plan.Steps) != 2 {
		t.Errorf("expected plan B (2 nmap steps) selected, got %d steps: %+v", len(plan.Steps), plan.Steps)
	}
	for _, step := range plan.Steps {
		if step.Tool != "nmap" {
			t.Errorf("expected nmap-only plan B selected, got tool=%s", step.Tool)
		}
	}
}
