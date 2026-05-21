package agent

import (
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// v0.5.2 Agent Lift A5: long-horizon context management.
// Findings past the recency window (12 most-recent) collapse to
// a 1-line summary unless they are HOT (flag / credential / share).
// This keeps the user prompt under the 32k vLLM context cliff
// without losing the breadcrumb data the agent needs to pivot.

func TestStrategist_LongHorizon_SummarizesOlderFindings(t *testing.T) {
	in := ProposeInput{
		EngagementID:  "eng-long-horizon",
		Goal:          "Scan 10.20.0.10",
		PriorFindings: makeNFindings(20, "boring_observation"),
	}
	got := strategistUserPrompt(in)
	// Should mention the summarization block.
	if !strings.Contains(got, "earlier findings (") {
		t.Error("expected 'earlier findings (...)' summarization header when >12 findings")
	}
	// Older findings should NOT have full stdout_preview.
	// Count occurrences of 'response_body:' -- should be <= 12 (recent window only).
	bodies := strings.Count(got, "response_body:")
	if bodies > 12 {
		t.Errorf("expected <= 12 response_body sections (recent window), got %d", bodies)
	}
}

func TestStrategist_LongHorizon_HotFindingsPromoted(t *testing.T) {
	findings := makeNFindings(20, "boring_observation")
	// Inject a HOT finding in the older window (index 3).
	findings[3] = wrapper.Finding{
		Kind:  "ctf_flag",
		Asset: "10.20.0.10",
		Title: "captured flag at /flag.txt",
		Detail: map[string]any{
			"flag": "HTB{test_flag_value}",
		},
	}
	in := ProposeInput{
		EngagementID:  "eng-hot-promote",
		Goal:          "Scan 10.20.0.10",
		PriorFindings: findings,
	}
	got := strategistUserPrompt(in)
	// HOT-PROMOTED marker should appear for the older HOT finding.
	if !strings.Contains(got, "HOT-PROMOTED") {
		t.Error("expected HOT-PROMOTED marker for older ctf_flag finding")
	}
	// Flag value should still be in the prompt despite being old.
	if !strings.Contains(got, "HTB{test_flag_value}") {
		t.Errorf("expected hot flag value preserved across summarization boundary, prompt:\n%s", got)
	}
}

func TestStrategist_LongHorizon_NoSummarizationUnderWindow(t *testing.T) {
	in := ProposeInput{
		EngagementID:  "eng-short",
		Goal:          "Scan 10.20.0.10",
		PriorFindings: makeNFindings(8, "boring_observation"),
	}
	got := strategistUserPrompt(in)
	if strings.Contains(got, "earlier findings (") {
		t.Error("expected no summarization block when findings <= 12")
	}
}

func TestIsHotFinding(t *testing.T) {
	cases := []struct {
		f    wrapper.Finding
		want bool
	}{
		{wrapper.Finding{Kind: "ctf_flag"}, true},
		{wrapper.Finding{Kind: "valid_credential"}, true},
		{wrapper.Finding{Kind: "ntlm_hash"}, true},
		{wrapper.Finding{Kind: "kerberoast_hash"}, true},
		{wrapper.Finding{Kind: "smb_share"}, true},
		{wrapper.Finding{Kind: "open_port"}, false},
		{wrapper.Finding{Kind: "boring", Detail: map[string]any{"flag": "X"}}, true},
		{wrapper.Finding{Kind: "boring", Detail: map[string]any{"captured_password": "X"}}, true},
		{wrapper.Finding{Kind: "boring"}, false},
	}
	for _, tc := range cases {
		got := isHotFinding(tc.f)
		if got != tc.want {
			t.Errorf("isHotFinding(%v) = %v, want %v", tc.f, got, tc.want)
		}
	}
}

func makeNFindings(n int, kind string) []wrapper.Finding {
	out := make([]wrapper.Finding, n)
	for i := range out {
		out[i] = wrapper.Finding{
			Kind:  kind,
			Asset: "10.20.0.10",
			Title: "obs-" + string(rune('a'+i%26)),
			Detail: map[string]any{
				"stdout_preview": strings.Repeat("filler ", 200),
			},
		}
	}
	return out
}
