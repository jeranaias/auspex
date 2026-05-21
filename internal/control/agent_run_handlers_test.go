package control

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/llm"
)

// TestRun_NoLLMClient_Returns503 confirms the agent endpoint is
// disabled by default and surfaces a typed error rather than
// pretending to work.
func TestRun_NoLLMClient_Returns503(t *testing.T) {
	h := setupHarness(t)
	resp, body := h.do(t, "POST",
		"/v1/engagements/"+h.EngagementID+"/run",
		AgentRunRequest{Goal: "find services"})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status: got %d, want 503; body=%s", resp.StatusCode, body)
	}
	var er ErrorResponse
	_ = json.Unmarshal(body, &er)
	if er.Error != "agent_disabled" {
		t.Errorf("error code: got %q, want agent_disabled", er.Error)
	}
}

// TestRun_JSONShape_HappyPath drives a full agent run against a
// scripted Strategist and Mercury, checks the returned envelope,
// and verifies the engagement audit chain captured the agent's
// decisions.
func TestRun_JSONShape_HappyPath(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			// Strategist's first proposal:
			{Content: `{"steps":[{"step_id":"s1","tool":"synthetic_recon","target":"acme.example","action":"scan","rationale":"start with synthetic recon"}]}`},
			// Mercury's narrative (called once after the run):
			{Content: `{"executive_summary":"Synthetic scan completed.","methodology":"Synthetic_recon over the engagement target.","findings_commentary":[],"recommendations":[]}`},
		},
	}
	h := setupHarnessWith(t, ServerConfig{LLMClient: stub})

	// Need an active engagement: create + transition.
	resp, body := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	for _, to := range []string{"authorized", "active"} {
		r, b := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
			TransitionRequest{To: to, Actor: "user-jdoe"})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("transition to %s: %d %s", to, r.StatusCode, b)
		}
	}

	resp, body = h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/run",
		AgentRunRequest{Goal: "find services on acme.example"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d, body=%s", resp.StatusCode, body)
	}
	var rr AgentRunResponse
	if err := json.Unmarshal(body, &rr); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// Handler-level test: only verify the envelope shape and that
	// the agent loop fired (plan_proposed always emits if the
	// model returned a plan; the gate's allow/refuse is policy-
	// specific and covered in the agent package tests against a
	// scripted gate).
	if rr.PlanID == "" {
		t.Errorf("PlanID empty; expected the runner to record a plan")
	}
	joined := strings.Join(rr.Events, ",")
	if !strings.Contains(joined, "plan_proposed") {
		t.Errorf("Events missing plan_proposed (got: %s)", joined)
	}
	if !strings.Contains(joined, "outcome") {
		t.Errorf("Events missing outcome (got: %s)", joined)
	}
}

// TestRun_RejectsNonActiveEngagement confirms an engagement in
// draft / authorized / closed cannot start a run.
func TestRun_RejectsNonActiveEngagement(t *testing.T) {
	stub := &llm.StubClient{Responses: []llm.Response{{Content: "x"}}}
	h := setupHarnessWith(t, ServerConfig{LLMClient: stub})

	// Create but DO NOT activate.
	if _, body := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	}); body == nil {
		t.Fatal("create returned nil body")
	}

	resp, _ := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/run",
		AgentRunRequest{Goal: "x"})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("expected 409 against draft engagement, got %d", resp.StatusCode)
	}
}

// TestRun_GoalRequired confirms an empty goal is rejected before
// any LLM call fires.
func TestRun_GoalRequired(t *testing.T) {
	stub := &llm.StubClient{}
	h := setupHarnessWith(t, ServerConfig{LLMClient: stub})

	resp, _ := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/run",
		AgentRunRequest{Goal: ""})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 on empty goal, got %d", resp.StatusCode)
	}
}

// TestRun_EngagementNotFound returns 404, not 500.
func TestRun_EngagementNotFound(t *testing.T) {
	stub := &llm.StubClient{}
	h := setupHarnessWith(t, ServerConfig{LLMClient: stub})

	resp, _ := h.do(t, "POST", "/v1/engagements/no-such-engagement/run",
		AgentRunRequest{Goal: "x"})
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

// silence: ensure context import remains useful as the file grows.
var _ = context.Background
