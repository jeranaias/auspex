package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/report"
)

func TestMercury_Compose_HappyPath(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Model: "test-model", Content: `{
				"executive_summary": "Two services discovered; one critical CVE on the front-end.",
				"methodology": "Subfinder enumerated subdomains; httpx probed live services; nuclei matched CVEs.",
				"findings_commentary": [
					{"asset": "api.acme.example", "severity": "critical", "commentary": "Unauthenticated admin path exposed via misconfigured Nginx."}
				],
				"recommendations": [
					{"priority": "P0", "action": "Patch Nginx to 1.26.x or constrain admin path", "rationale": "Active exploitation observed; KEV-listed."}
				]
			}`},
		},
	}
	m := &Mercury{Client: stub}

	n, err := m.Compose(context.Background(), MercuryInput{
		EngagementID: "ENG-1",
		Goal:         "external recon",
		Findings: []report.FindingSummary{
			{Kind: "nuclei_match", Asset: "api.acme.example", Severity: "critical", Title: "CVE-2024-XXXX"},
		},
	})
	if err != nil {
		t.Fatalf("Compose: %v", err)
	}
	if n.GeneratedBy != "mercury" {
		t.Errorf("GeneratedBy = %q", n.GeneratedBy)
	}
	if n.Model != "test-model" {
		t.Errorf("Model = %q, want test-model", n.Model)
	}
	if !strings.Contains(n.ExecutiveSummary, "critical") {
		t.Errorf("executive_summary missing expected content: %q", n.ExecutiveSummary)
	}
	if len(n.FindingsCommentary) != 1 || n.FindingsCommentary[0].Severity != "critical" {
		t.Errorf("findings_commentary unexpected: %+v", n.FindingsCommentary)
	}
	if len(n.Recommendations) != 1 || n.Recommendations[0].Priority != "P0" {
		t.Errorf("recommendations unexpected: %+v", n.Recommendations)
	}
}

func TestMercury_Compose_RejectsMissingExecutiveSummary(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: `{"executive_summary": "", "methodology": "x", "findings_commentary": [], "recommendations": []}`},
		},
	}
	m := &Mercury{Client: stub}
	_, err := m.Compose(context.Background(), MercuryInput{EngagementID: "X"})
	if err == nil {
		t.Fatal("expected rejection on missing executive_summary")
	}
	if !strings.Contains(err.Error(), "executive_summary") {
		t.Errorf("error should mention executive_summary: %v", err)
	}
}

func TestMercury_Compose_TolersMarkdownCodeFences(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: "```json\n{\"executive_summary\": \"a\", \"methodology\": \"b\", \"findings_commentary\": [], \"recommendations\": []}\n```"},
		},
	}
	m := &Mercury{Client: stub}
	n, err := m.Compose(context.Background(), MercuryInput{EngagementID: "X"})
	if err != nil {
		t.Fatalf("code-fence parse: %v", err)
	}
	if n.ExecutiveSummary != "a" || n.Methodology != "b" {
		t.Errorf("parse off: %+v", n)
	}
}

func TestMercury_PromptIncludesSeverityOrderedFindings(t *testing.T) {
	captured := &capturingClient{}
	m := &Mercury{Client: captured}

	_, _ = m.Compose(context.Background(), MercuryInput{
		EngagementID: "ENG-1",
		Findings: []report.FindingSummary{
			{Severity: "low", Title: "low-finding"},
			{Severity: "critical", Title: "critical-finding"},
			{Severity: "medium", Title: "medium-finding"},
		},
	})

	prompt := captured.lastPrompt
	criticalIdx := strings.Index(prompt, "critical-finding")
	mediumIdx := strings.Index(prompt, "medium-finding")
	lowIdx := strings.Index(prompt, "low-finding")
	if criticalIdx < 0 || mediumIdx < 0 || lowIdx < 0 {
		t.Fatalf("findings missing from prompt: %s", prompt)
	}
	if !(criticalIdx < mediumIdx && mediumIdx < lowIdx) {
		t.Errorf("severity ordering wrong: critical=%d medium=%d low=%d", criticalIdx, mediumIdx, lowIdx)
	}
}

// capturingClient records the most recent prompt for inspection.
type capturingClient struct {
	lastPrompt string
}

func (c *capturingClient) Generate(_ context.Context, req llm.Request) (*llm.Response, error) {
	c.lastPrompt = req.UserPrompt
	return &llm.Response{Content: `{"executive_summary":"x","methodology":"y","findings_commentary":[],"recommendations":[]}`}, nil
}
