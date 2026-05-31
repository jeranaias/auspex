package control

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// TestUI_GuidePageRenders verifies the getting-started tutorial renders the
// four-step walkthrough and a launch CTA for an authenticated operator.
func TestUI_GuidePageRenders(t *testing.T) {
	h := setupHarness(t)
	cookie := loginCookie(t, h, "valid-token")

	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/guide", nil)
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
	for _, want := range []string{
		"Run an AI red team",   // hero
		"Pick a target",        // step 1
		"Get two approvals",    // step 2 (dual-control)
		"Watch it work",        // step 3
		"Verify the capture",   // step 4
		"Start a red-team run", // CTA
	} {
		if !strings.Contains(body, want) {
			t.Errorf("guide page missing %q", want)
		}
	}
}

// TestUI_GuideDeepLinksEngagement verifies the walkthrough deep-links its
// "watch a real run" CTA at an existing engagement when one is present.
func TestUI_GuideDeepLinksEngagement(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	cookie := loginCookie(t, h, "valid-token")

	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/guide", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	body := readAll(t, resp)
	if !strings.Contains(body, "/ui/engagements/"+h.EngagementID+"/replay") {
		t.Errorf("guide page missing replay deep-link for %q", h.EngagementID)
	}
}
