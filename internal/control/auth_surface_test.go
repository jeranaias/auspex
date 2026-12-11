package control

import (
	"net/http"
	"testing"
)

// TestAuthSurface_ProtectedEndpointsRequireToken locks the auth
// contract for every privileged HTTP endpoint. Any future refactor
// that accidentally drops authMiddleware from one of these paths
// will fail here. Inspired by CVE-2026-44338 (PraisonAI shipped an
// agent server with auth disabled by default; 3h44m advisory-to-
// exploitation window) -- this regression-pin makes that class of
// bug impossible to ship from auspex.
//
// PUBLIC endpoints (intentionally unauth):
//   - GET /healthz
//   - GET /v1/version
//
// PROTECTED endpoints (must 401 without bearer token):
//   - everything else under /v1/engagements/...
//   - everything under /ui/... that isn't the login form
func TestAuthSurface_ProtectedEndpointsRequireToken(t *testing.T) {
	h := setupHarness(t)
	h.Token = "" // strip token; we want 401 responses

	// (method, path, expectStatusFamily)
	// expect-status families: 401 for protected, 200 for public
	cases := []struct {
		name       string
		method     string
		path       string
		mustReject bool
	}{
		// public surface
		{"healthz", http.MethodGet, "/healthz", false},
		{"version", http.MethodGet, "/v1/version", false},

		// protected v1 surface
		{"create engagement", http.MethodPost, "/v1/engagements", true},
		{"list engagements", http.MethodGet, "/v1/engagements", true},
		{"get engagement", http.MethodGet, "/v1/engagements/eng-test", true},
		{"transition engagement", http.MethodPost, "/v1/engagements/eng-test/transition", true},
		{"evaluate engagement", http.MethodPost, "/v1/engagements/eng-test/evaluate", true},
		{"invoke engagement", http.MethodPost, "/v1/engagements/eng-test/invoke", true},
		// /v1/engagements/{id}/run is the auspex /chat equivalent --
		// CVE-2026-44338 attacked exactly this endpoint shape on
		// PraisonAI. Pin its auth requirement.
		{"run engagement (CVE-2026-44338 class)", http.MethodPost, "/v1/engagements/eng-test/run", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, _ := h.do(t, tc.method, tc.path, nil)
			if tc.mustReject {
				if resp.StatusCode != http.StatusUnauthorized {
					t.Errorf("expected 401 on %s %s without token; got %d",
						tc.method, tc.path, resp.StatusCode)
				}
			} else {
				if resp.StatusCode == http.StatusUnauthorized {
					t.Errorf("public endpoint %s %s should not require auth; got 401",
						tc.method, tc.path)
				}
			}
		})
	}
}

// TestAuthSurface_InvalidTokenRejected pins that even a malformed
// bearer token is rejected. CVE-class: some frameworks accept any
// nonempty Authorization header (no actual validation). This pins
// that auspex's authMiddleware actually validates the token against
// the configured allowlist.
func TestAuthSurface_InvalidTokenRejected(t *testing.T) {
	h := setupHarness(t)
	h.Token = "definitely-not-a-real-token"
	resp, _ := h.do(t, http.MethodGet, "/v1/engagements", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 with bogus token; got %d", resp.StatusCode)
	}
}

// TestAuthSurface_MissingBearerPrefix tests the parsing edge case
// where the Authorization header is present but missing the "Bearer"
// prefix. authMiddleware must still 401.
func TestAuthSurface_MissingBearerPrefix(t *testing.T) {
	h := setupHarness(t)
	realToken := h.Token
	h.Token = "" // disable the do() helper's Bearer prepend
	req, _ := http.NewRequest(http.MethodGet, h.URL+"/v1/engagements", nil)
	// Raw token (no "Bearer " prefix). Real token value, just wrong shape.
	req.Header.Set("Authorization", realToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 when Authorization header lacks Bearer prefix; got %d", resp.StatusCode)
	}
}
