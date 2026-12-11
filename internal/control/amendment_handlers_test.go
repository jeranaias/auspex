package control

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/amendmentstore"
)

// TestUI_AmendmentsList_RendersProposedAndPropose builds the
// amendments page for an engagement that has one proposed amendment;
// verifies the list shows the row and the propose form is present.
func TestUI_AmendmentsList_RendersProposedAndPropose(t *testing.T) {
	dir := t.TempDir()
	amendStore, err := amendmentstore.OpenSQLite(filepath.Join(dir, "amend.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer amendStore.Close() //nolint:errcheck

	h := setupHarnessWith(t, ServerConfig{AmendmentStore: amendStore})

	// Need an engagement to exist; the harness creates one for the
	// happy path tests by POST /v1/engagements with the bundled policy.
	resp, body := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create engagement: %d body=%s", resp.StatusCode, body)
	}

	// Seed a proposed amendment directly via the store.
	if err := amendStore.Create(t.Context(), amendmentstore.Record{
		AmendmentID:  "amd-test-001",
		EngagementID: h.EngagementID,
		Shape:        "expansion",
		ProposedBy:   "user-jmorgan",
		Reason:       "add subnet 198.51.101.0/24",
	}); err != nil {
		t.Fatal(err)
	}

	// Authenticate against the UI.
	loginResp := h.uiLogin(t)
	cookie := pickSession(t, loginResp)

	req, _ := http.NewRequest("GET",
		h.URL+"/ui/engagements/"+h.EngagementID+"/amendments", nil)
	req.AddCookie(cookie)
	got, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close() //nolint:errcheck
	if got.StatusCode != http.StatusOK {
		t.Fatalf("status: %d", got.StatusCode)
	}
	pageBody := mustReadBody(t, got)
	for _, want := range []string{
		"amd-test-001",
		"add subnet 198.51.101.0/24",
		"Propose",
		"shape",
	} {
		if !strings.Contains(pageBody, want) {
			t.Errorf("amendments page missing %q", want)
		}
	}
}

// TestUI_AmendmentsPost_StoresProposedRow submits the propose form
// and verifies the store gained a row in proposed state.
func TestUI_AmendmentsPost_StoresProposedRow(t *testing.T) {
	dir := t.TempDir()
	amendStore, err := amendmentstore.OpenSQLite(filepath.Join(dir, "amend.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer amendStore.Close() //nolint:errcheck

	h := setupHarnessWith(t, ServerConfig{AmendmentStore: amendStore})
	if _, body := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	}); body == nil {
		t.Fatal("create returned nil body")
	}

	loginResp := h.uiLogin(t)
	cookie := pickSession(t, loginResp)

	form := url.Values{}
	form.Set("shape", "expansion")
	form.Set("reason", "add subnet 198.51.101.0/24")
	form.Set("add_networks", "198.51.101.0/24")

	req, _ := http.NewRequest("POST",
		h.URL+"/ui/engagements/"+h.EngagementID+"/amendments",
		strings.NewReader(form.Encode()))
	req.AddCookie(cookie)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	got, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close() //nolint:errcheck
	if got.StatusCode != http.StatusSeeOther {
		t.Fatalf("status: got %d, want 303", got.StatusCode)
	}

	records, err := amendStore.ListByEngagement(t.Context(), h.EngagementID)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("amendments stored = %d, want 1", len(records))
	}
	r := records[0]
	if r.Shape != "expansion" {
		t.Errorf("Shape = %q", r.Shape)
	}
	if r.State != amendmentstore.StateProposed {
		t.Errorf("State = %q, want proposed", r.State)
	}
	if !strings.Contains(r.YAMLBody, "198.51.101.0/24") {
		t.Errorf("YAMLBody missing the CIDR: %s", r.YAMLBody)
	}
}

// --- test helpers ---

// uiLogin issues a UI login and returns the response carrying the
// session cookie.
func (h *testHarness) uiLogin(t *testing.T) *http.Response {
	t.Helper()
	form := url.Values{}
	form.Set("token", h.Token)
	req, _ := http.NewRequest("POST", h.URL+"/ui/login",
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func pickSession(t *testing.T, resp *http.Response) *http.Cookie {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookieName {
			return c
		}
	}
	t.Fatalf("session cookie %q not set", SessionCookieName)
	return nil
}

func mustReadBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	buf := make([]byte, 1<<16)
	n, _ := resp.Body.Read(buf)
	return string(buf[:n])
}

var _ = httptest.NewServer // keep import used across compile units
