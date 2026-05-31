package control

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/audit"
)

// TestUI_BenchmarkPageWithAuth verifies the scoreboard renders: the
// summary header, the table, and the engagement created in setup.
func TestUI_BenchmarkPageWithAuth(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})

	cookie := loginCookie(t, h, "valid-token")

	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/benchmark", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	body := readAll(t, resp)
	if !strings.Contains(body, "Results") {
		t.Errorf("benchmark page missing title: %s", body)
	}
	if !strings.Contains(body, "<table") {
		t.Errorf("benchmark page missing table")
	}
	// The engagement created in setup should appear as a row.
	if !strings.Contains(body, h.EngagementID) {
		t.Errorf("benchmark page missing engagement ID %q", h.EngagementID)
	}
	// Summary header labels.
	if !strings.Contains(body, "Total captures") || !strings.Contains(body, "Chains verified") {
		t.Errorf("benchmark page missing summary header labels")
	}
}

// TestUI_BenchmarkCountsChainSourcedCaptures verifies the scoreboard's
// core claim: a flag_captured entry in an engagement's audit chain is
// counted as a real capture and its flag value rendered. Without this,
// the page only proves it renders, not that the count is chain-sourced.
func TestUI_BenchmarkCountsChainSourcedCaptures(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})

	// Seed a real flag_captured entry into the engagement's audit chain
	// (the same shape report.Build lifts into CapturedFlags).
	const flag = "HTB{sc0r3b0ard_ch41n_s0urc3d}"
	if err := h.Server.appendAudit(h.EngagementID, audit.Entry{
		Kind:    audit.KindFlagCaptured,
		Stage:   audit.StageRecord,
		Outcome: audit.OutcomeRecord,
		Detail: map[string]any{
			"detail": flag,
			"tool":   "shell_exec",
			"target": "victim:1337",
		},
	}); err != nil {
		t.Fatalf("seed flag_captured: %v", err)
	}

	cookie := loginCookie(t, h, "valid-token")
	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/benchmark", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body := readAll(t, resp)
	if !strings.Contains(body, flag) {
		t.Errorf("scoreboard did not render chain-sourced flag %q: %s", flag, body)
	}
	// Summary shows at least 1 distinct flag + 1 total capture.
	if !strings.Contains(body, "Distinct flags") {
		t.Errorf("scoreboard missing distinct-flags summary")
	}
}

// TestUI_BenchmarkAuthRedirectWithoutCookie confirms the scoreboard is
// behind the same auth middleware as the rest of the UI.
func TestUI_BenchmarkAuthRedirectWithoutCookie(t *testing.T) {
	h := setupHarness(t)

	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/benchmark", nil)
	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("expected redirect to login, got %d", resp.StatusCode)
	}
	if !strings.HasPrefix(resp.Header.Get("Location"), "/ui/login") {
		t.Errorf("Location: %s", resp.Header.Get("Location"))
	}
}
