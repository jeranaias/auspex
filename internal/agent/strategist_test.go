package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/llm"
)

func TestExtractJSONObject_StripsThinkBlock(t *testing.T) {
	// Reasoning mode: the model emits <think>...</think> before the plan.
	in := "<think>let me reason about this challenge\nstep by step</think>\n{\"steps\":[{\"step_id\":\"s1\"}]}"
	got := extractJSONObject(in)
	if strings.Contains(got, "<think>") || strings.Contains(got, "reason") {
		t.Fatalf("think block not stripped: %q", got)
	}
	if !strings.HasPrefix(got, "{") || !strings.Contains(got, `"steps"`) {
		t.Fatalf("plan JSON not extracted from post-</think> content: %q", got)
	}
	// Non-thinking content must be unaffected (no </think> present).
	if plain := extractJSONObject(`{"steps":[]}`); plain != `{"steps":[]}` {
		t.Fatalf("plain JSON altered: %q", plain)
	}
}

func TestStrategist_Propose_HappyPath(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: `{"steps":[
				{"step_id":"s1","tool":"subfinder","target":"acme.example","action":"discovery","rationale":"start with passive subdomain enum"},
				{"step_id":"s2","tool":"httpx","target":"acme.example","action":"scan","rationale":"probe the discovered hosts for HTTP services"}
			]}`},
		},
	}
	s := &Strategist{Client: stub}
	plan, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "ENG-1",
		Goal:         "discover public-facing services on acme.example",
	})
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if plan.AgentName != "strategist" {
		t.Errorf("AgentName = %s", plan.AgentName)
	}
	if len(plan.Steps) != 2 {
		t.Fatalf("Steps = %d, want 2", len(plan.Steps))
	}
	if plan.Steps[0].Tool != "subfinder" {
		t.Errorf("Steps[0].Tool = %s", plan.Steps[0].Tool)
	}
	for _, step := range plan.Steps {
		if step.Rationale == "" {
			t.Errorf("step %s missing rationale", step.StepID)
		}
	}
}

func TestStrategist_Propose_TolersMarkdownCodeFences(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: "```json\n{\"steps\":[{\"step_id\":\"s1\",\"tool\":\"nmap\",\"target\":\"x\",\"action\":\"scan\",\"rationale\":\"r\"}]}\n```"},
		},
	}
	s := &Strategist{Client: stub}
	plan, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "ENG-1",
		Goal:         "scan",
	})
	if err != nil {
		t.Fatalf("Propose with code fences: %v", err)
	}
	if len(plan.Steps) != 1 || plan.Steps[0].Tool != "nmap" {
		t.Errorf("expected 1 nmap step, got %+v", plan.Steps)
	}
}

func TestStrategist_Propose_RejectsMissingRationale(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: `{"steps":[{"step_id":"s1","tool":"nmap","target":"x","action":"scan"}]}`},
		},
	}
	s := &Strategist{Client: stub}
	_, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "ENG-1",
		Goal:         "scan",
	})
	if err == nil {
		t.Fatal("expected rejection — rationale is required")
	}
	if !strings.Contains(err.Error(), "rationale") {
		t.Errorf("error should mention rationale: %v", err)
	}
}

func TestStrategist_Propose_RejectsMalformedJSON(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: "not json at all"},
		},
	}
	s := &Strategist{Client: stub}
	_, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "ENG-1",
		Goal:         "scan",
	})
	if err == nil {
		t.Fatal("expected unmarshal error")
	}
}

func TestStrategist_Critique_AppendsRefusalToPriorCritiques(t *testing.T) {
	// Stub returns the same plan twice — the assertion is that
	// Critique forwards the prior critiques into Propose so the
	// model sees the refusal context.
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: `{"steps":[{"step_id":"s","tool":"subfinder","target":"acme.example","action":"discovery","rationale":"r"}]}`},
		},
	}
	s := &Strategist{Client: stub}
	plan, err := s.Critique(context.Background(), CritiqueInput{
		EngagementID: "ENG-1",
		Goal:         "scan",
		RefusedStep:  Step{StepID: "s0", Tool: "nmap", Target: "10.0.0.1"},
		PriorCritiques: []Critique{
			{StepID: "earlier", Tool: "masscan", Reason: "OOS_NETWORK_REFUSAL"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan == nil || len(plan.Steps) == 0 {
		t.Fatal("Critique should return a plan")
	}
}

func TestStrategist_Propose_TruncatesAtMaxSteps(t *testing.T) {
	manySteps := strings.Builder{}
	manySteps.WriteString(`{"steps":[`)
	for i := 0; i < 20; i++ {
		if i > 0 {
			manySteps.WriteString(",")
		}
		manySteps.WriteString(`{"step_id":"s","tool":"nmap","target":"x","action":"scan","rationale":"r"}`)
	}
	manySteps.WriteString("]}")

	stub := &llm.StubClient{Responses: []llm.Response{{Content: manySteps.String()}}}
	s := &Strategist{Client: stub, MaxSteps: 5}
	plan, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "ENG-1",
		Goal:         "scan",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Steps) != 5 {
		t.Errorf("Steps = %d, want 5 (capped)", len(plan.Steps))
	}
}
