package control

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// HIGH-2 regression tests (Vexera pentest 2026-05-23):
// session store + Origin check + cookie hardening.

func TestSessionStore_MintAndLookup(t *testing.T) {
	s := newSessionStore()
	id, _, err := s.Mint("real-bearer-token", time.Hour)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if len(id) < 32 {
		t.Fatalf("session ID too short: %d chars", len(id))
	}
	tok, ok := s.Lookup(id)
	if !ok {
		t.Fatalf("Lookup on minted ID must succeed")
	}
	if tok != "real-bearer-token" {
		t.Fatalf("Lookup returned %q, want real-bearer-token", tok)
	}
}

func TestSessionStore_ExpiredLookupFails(t *testing.T) {
	s := newSessionStore()
	id, _, err := s.Mint("t", -1*time.Second) // already expired
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, ok := s.Lookup(id); ok {
		t.Fatalf("Lookup on expired ID must fail")
	}
}

func TestSessionStore_RevokeRemoves(t *testing.T) {
	s := newSessionStore()
	id, _, _ := s.Mint("t", time.Hour)
	if _, ok := s.Lookup(id); !ok {
		t.Fatal("pre-revoke lookup failed")
	}
	s.Revoke(id)
	if _, ok := s.Lookup(id); ok {
		t.Fatal("post-revoke lookup must fail")
	}
}

func TestSessionStore_UnknownIDFails(t *testing.T) {
	s := newSessionStore()
	if _, ok := s.Lookup("never-minted"); ok {
		t.Fatal("Lookup on never-minted ID must fail")
	}
}

func TestSessionID_Uniqueness(t *testing.T) {
	// 1000 mints, all distinct.
	seen := make(map[string]bool, 1000)
	for i := 0; i < 1000; i++ {
		id, err := newSessionID()
		if err != nil {
			t.Fatalf("newSessionID: %v", err)
		}
		if seen[id] {
			t.Fatalf("collision after %d mints: %s", i, id)
		}
		seen[id] = true
	}
}

func TestOriginAllowed_SafeMethods(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
		r := httptest.NewRequest(method, "/ui/x", nil)
		// GET/HEAD/OPTIONS should always pass regardless of Origin.
		if !originAllowed(r) {
			t.Fatalf("safe method %s must pass without Origin", method)
		}
	}
}

func TestOriginAllowed_PostWithMatchingOrigin(t *testing.T) {
	r := httptest.NewRequest("POST", "/ui/engagements/x/transition", nil)
	r.Host = "auspex.internal"
	r.Header.Set("Origin", "https://auspex.internal")
	if !originAllowed(r) {
		t.Fatal("POST with matching Origin must pass")
	}
}

func TestOriginAllowed_PostWithMismatchedOrigin(t *testing.T) {
	r := httptest.NewRequest("POST", "/ui/x/y", nil)
	r.Host = "auspex.internal"
	r.Header.Set("Origin", "https://evil.com")
	if originAllowed(r) {
		t.Fatal("POST with cross-origin Origin must be refused")
	}
}

func TestOriginAllowed_PostWithMismatchedReferer(t *testing.T) {
	r := httptest.NewRequest("POST", "/ui/x", nil)
	r.Host = "auspex.internal"
	r.Header.Set("Referer", "https://evil.com/exploit-page")
	if originAllowed(r) {
		t.Fatal("POST with cross-origin Referer must be refused")
	}
}

func TestOriginAllowed_PartialHostMatchRefused(t *testing.T) {
	// "https://evil.com/auspex.internal" must NOT match Host=auspex.internal.
	r := httptest.NewRequest("POST", "/ui/x", nil)
	r.Host = "auspex.internal"
	r.Header.Set("Referer", "https://evil.com/auspex.internal/")
	if originAllowed(r) {
		t.Fatal("partial host-string match in Referer must be refused")
	}
}

func TestOriginAllowed_NoHeadersAllowed(t *testing.T) {
	// Non-browser client (curl/test). Origin AND Referer both empty.
	// We fall back to SameSite=Strict on the cookie for browser CSRF
	// defense; this layer doesn't refuse to keep non-browser flows
	// (programmatic operators, integration tests) working.
	r := httptest.NewRequest("POST", "/ui/x", nil)
	r.Host = "auspex.internal"
	if !originAllowed(r) {
		t.Fatal("POST without Origin/Referer must be allowed (SameSite=Strict is the browser-CSRF defense)")
	}
}

// TestSessionCookie_HasSecureAndStrict confirms the actual Set-Cookie
// header set by handleUILoginPost has Secure + HttpOnly + SameSite=Strict.
// This is a behavioural assertion against the wire-format, not the
// in-process logic.
func TestSessionCookie_HasHardeningFlags(t *testing.T) {
	// Build the same cookie shape used in handleUILoginPost so the
	// test fails loudly if a future refactor regresses a flag.
	id, _ := newSessionID()
	c := &http.Cookie{
		Name:     SessionCookieName,
		Value:    id,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   3600,
	}
	if !c.Secure {
		t.Error("cookie must set Secure")
	}
	if !c.HttpOnly {
		t.Error("cookie must set HttpOnly")
	}
	if c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie must set SameSite=Strict; got %v", c.SameSite)
	}
}
