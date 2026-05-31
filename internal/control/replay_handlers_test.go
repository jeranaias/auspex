package control

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/audit"
)

// TestUI_ReplayRendersKillChain seeds a tool_invocation + a flag_captured
// into an engagement chain and verifies the replay timeline renders the
// step, the captured flag, and the chain-verification framing.
func TestUI_ReplayRendersKillChain(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})

	// A tool invocation (becomes a replay step) ...
	if err := h.Server.appendAudit(h.EngagementID, audit.Entry{
		Kind:    audit.KindToolInvocation,
		Stage:   audit.StageRecord,
		Outcome: audit.OutcomeRecord,
		Detail: map[string]any{
			"tool":          "shell_exec",
			"target":        "victim:1337",
			"invocation_id": "inv-1",
			"exit_code":     0,
		},
	}); err != nil {
		t.Fatalf("seed invocation: %v", err)
	}
	// ... and the flag capture.
	const flag = "HTB{r3pl4y_k1ll_ch41n}"
	if err := h.Server.appendAudit(h.EngagementID, audit.Entry{
		Kind:    audit.KindFlagCaptured,
		Stage:   audit.StageRecord,
		Outcome: audit.OutcomeRecord,
		Detail:  map[string]any{"detail": flag, "tool": "shell_exec", "target": "victim:1337"},
	}); err != nil {
		t.Fatalf("seed flag: %v", err)
	}

	cookie := loginCookie(t, h, "valid-token")
	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/engagements/"+h.EngagementID+"/replay", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d", resp.StatusCode)
	}
	body := readAll(t, resp)
	for _, want := range []string{"command-by-command", "shell_exec", "victim:1337", flag} {
		if !strings.Contains(body, want) {
			t.Errorf("replay page missing %q", want)
		}
	}
}

// TestUI_ReplayJSONLiveEndpoint verifies the cookie-authed live-poll endpoint
// (/ui/engagements/{id}/replay.json) returns chain-sourced JSON for the
// in-place live graphic. Without it, the live replay can't update without a
// bearer token the browser doesn't hold.
func TestUI_ReplayJSONLiveEndpoint(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	if err := h.Server.appendAudit(h.EngagementID, audit.Entry{
		Kind: audit.KindToolInvocation, Stage: audit.StageRecord, Outcome: audit.OutcomeRecord,
		Detail: map[string]any{"tool": "nmap", "target": "10.20.0.0/24", "invocation_id": "inv-1", "exit_code": 0},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	cookie := loginCookie(t, h, "valid-token")
	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/engagements/"+h.EngagementID+"/replay.json", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("expected json content-type, got %q", ct)
	}
	body := readAll(t, resp)
	for _, want := range []string{`"steps"`, `"summary"`, "nmap"} {
		if !strings.Contains(body, want) {
			t.Errorf("live replay json missing %q", want)
		}
	}
	// Must require the UI cookie (no cookie -> redirect to login, not 200 JSON).
	req2, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/engagements/"+h.EngagementID+"/replay.json", nil)
	req2.Header.Set("Accept", "application/json")
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp2, err := cl.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close() //nolint:errcheck
	if resp2.StatusCode == http.StatusOK {
		t.Errorf("replay.json must require UI auth; got 200 without cookie")
	}
}

// TestReplayJSON_ReturnsChainSourcedSteps verifies the JSON API emits the
// same chain-sourced timeline (step + captured flag) for external dashboards.
func TestReplayJSON_ReturnsChainSourcedSteps(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	if err := h.Server.appendAudit(h.EngagementID, audit.Entry{
		Kind: audit.KindToolInvocation, Stage: audit.StageRecord, Outcome: audit.OutcomeRecord,
		Detail: map[string]any{"tool": "nmap", "target": "10.20.0.0/24", "invocation_id": "inv-1", "exit_code": 0},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	const flag = "HTB{json_replay}"
	if err := h.Server.appendAudit(h.EngagementID, audit.Entry{
		Kind: audit.KindFlagCaptured, Stage: audit.StageRecord, Outcome: audit.OutcomeRecord,
		Detail: map[string]any{"detail": flag, "tool": "nmap", "target": "10.20.0.0/24"},
	}); err != nil {
		t.Fatalf("seed flag: %v", err)
	}

	resp, body := h.do(t, "GET", "/v1/engagements/"+h.EngagementID+"/replay", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d, body=%s", resp.StatusCode, body)
	}
	out := string(body)
	for _, want := range []string{`"engagement_id"`, `"steps"`, `"nmap"`, `"flag":"` + flag + `"`} {
		if !strings.Contains(out, want) {
			t.Errorf("JSON replay missing %q: %s", want, out)
		}
	}
}

// TestUI_ReplayNotFoundForUnknownEngagement confirms a 404 for a missing id.
func TestUI_ReplayNotFoundForUnknownEngagement(t *testing.T) {
	h := setupHarness(t)
	cookie := loginCookie(t, h, "valid-token")
	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/engagements/eng-does-not-exist/replay", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 for unknown engagement, got %d", resp.StatusCode)
	}
}
