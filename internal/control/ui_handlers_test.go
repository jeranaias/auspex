package control

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestUI_RootRedirectsToEngagements(t *testing.T) {
	h := setupHarness(t)

	req, _ := http.NewRequestWithContext(context.Background(), "GET", h.URL+"/ui", nil)
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc != "/ui/engagements" {
		t.Errorf("Location: got %q, want /ui/engagements", loc)
	}
}

func TestUI_LoginGetReturnsForm(t *testing.T) {
	h := setupHarness(t)
	h.Token = ""
	resp, body := h.do(t, "GET", "/ui/login", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d", resp.StatusCode)
	}
	out := string(body)
	if !strings.Contains(out, "<form") || !strings.Contains(out, `name="token"`) {
		t.Errorf("login page missing form: %s", out)
	}
}

func TestUI_AuthRedirectWithoutCookie(t *testing.T) {
	h := setupHarness(t)

	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/engagements", nil)
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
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

func TestUI_LoginPostSetsCookie(t *testing.T) {
	h := setupHarness(t)
	h.Token = ""

	form := url.Values{}
	form.Set("token", "valid-token")

	req, err := http.NewRequestWithContext(context.Background(), "POST",
		h.URL+"/ui/login", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// Don't follow redirects so we can inspect the response
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", resp.StatusCode)
	}

	cookies := resp.Cookies()
	var session string
	for _, c := range cookies {
		if c.Name == SessionCookieName {
			session = c.Value
		}
	}
	if session == "" {
		t.Fatal("session cookie not set")
	}
}

func TestUI_LoginInvalidTokenShowsError(t *testing.T) {
	h := setupHarness(t)
	h.Token = ""

	form := url.Values{}
	form.Set("token", "wrong-token")

	req, _ := http.NewRequestWithContext(context.Background(), "POST",
		h.URL+"/ui/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 (form re-render), got %d", resp.StatusCode)
	}
	body := readAll(t, resp)
	if !strings.Contains(body, "Invalid token") {
		t.Errorf("expected error message in form: %s", body)
	}
}

func TestUI_EngagementsPageWithAuth(t *testing.T) {
	h := setupHarness(t)
	// Create an engagement first
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})

	// Login to get session cookie
	cookie := loginCookie(t, h, "valid-token")

	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/engagements", nil)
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
	if !strings.Contains(body, h.EngagementID) {
		t.Errorf("engagements page missing engagement ID: %s", body)
	}
	if !strings.Contains(body, `<table`) {
		t.Errorf("engagements page missing table")
	}
}

func TestUI_EngagementDetailWithAuth(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})

	cookie := loginCookie(t, h, "valid-token")

	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/engagements/"+h.EngagementID, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})

	resp, _ := http.DefaultClient.Do(req)
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d", resp.StatusCode)
	}
	body := readAll(t, resp)

	required := []string{
		h.EngagementID,
		"draft",                   // current state
		"Engagement",              // section heading
		"Transitions",             // available transitions section
		"Gate Activity",           // stat panel
	}
	for _, s := range required {
		if !strings.Contains(body, s) {
			t.Errorf("detail page missing %q", s)
		}
	}
}

func TestUI_EngagementNotFoundReturns404(t *testing.T) {
	h := setupHarness(t)
	cookie := loginCookie(t, h, "valid-token")

	req, _ := http.NewRequestWithContext(context.Background(), "GET",
		h.URL+"/ui/engagements/nonexistent", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})

	resp, _ := http.DefaultClient.Do(req)
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestUI_TransitionFormPostRedirects(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	cookie := loginCookie(t, h, "valid-token")

	form := url.Values{}
	form.Set("to", "authorized")

	req, _ := http.NewRequestWithContext(context.Background(), "POST",
		h.URL+"/ui/engagements/"+h.EngagementID+"/transition",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("expected 303, got %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "/ui/engagements/"+h.EngagementID) {
		t.Errorf("Location: %s", loc)
	}
}

// --- helpers ---

func loginCookie(t *testing.T, h *testHarness, token string) string {
	t.Helper()
	form := url.Values{}
	form.Set("token", token)

	req, _ := http.NewRequestWithContext(context.Background(), "POST",
		h.URL+"/ui/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck

	for _, c := range resp.Cookies() {
		if c.Name == SessionCookieName {
			return c.Value
		}
	}
	t.Fatal("login did not set session cookie")
	return ""
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	buf := make([]byte, 1<<16)
	n, _ := resp.Body.Read(buf)
	return string(buf[:n])
}
