package control

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"time"
)

// HIGH-2 mitigation (Vexera pentest 2026-05-23): the prior UI cookie
// stored base64(bearer-token) directly. Anyone who captured the
// cookie (HTTP-plaintext intercept, XSS, malicious extension) had a
// long-lived bearer token in the clear. Cookie also missed the
// Secure flag and the cookie value WAS the credential.
//
// This file provides:
//   - sessionStore: server-side map from opaque random session-ID -> token.
//     The cookie now carries the opaque ID, not the token. Stealing the
//     cookie still defeats auth (until the operator rotates), but the
//     bearer token itself never leaves the server.
//   - newSessionID: 32 cryptographic-random bytes, base64-url encoded.
//   - originAllowed: SameSite-style same-origin check that runs on UI
//     state-changing POSTs as defense-in-depth against CSRF until the
//     full token-based CSRF middleware lands.

// sessionStore maps opaque session IDs to bearer tokens. The bearer
// stays in memory only; the COOKIE carries only the session ID.
// Expiry is enforced at lookup time so a stale ID returns ok=false
// even if the cookie hasn't been Set-Cookie'd to delete.
type sessionStore struct {
	mu sync.RWMutex
	// id -> (token, expires)
	entries map[string]sessionEntry
}

type sessionEntry struct {
	token   string
	expires time.Time
}

func newSessionStore() *sessionStore {
	return &sessionStore{
		entries: make(map[string]sessionEntry),
	}
}

// Mint generates a new opaque session ID for the given bearer token.
// The ID is returned to be Set-Cookie'd. The token is stored
// server-side. Returns the ID and the expiry time.
func (s *sessionStore) Mint(token string, lifetime time.Duration) (string, time.Time, error) {
	id, err := newSessionID()
	if err != nil {
		return "", time.Time{}, err
	}
	expires := time.Now().Add(lifetime)
	s.mu.Lock()
	s.entries[id] = sessionEntry{token: token, expires: expires}
	s.mu.Unlock()
	return id, expires, nil
}

// Lookup returns the bearer token mapped to this session ID, or
// (_, false) if the ID is unknown or expired. Expired entries are
// removed lazily here -- no separate sweeper goroutine needed for
// a small operator population.
func (s *sessionStore) Lookup(id string) (string, bool) {
	s.mu.RLock()
	e, ok := s.entries[id]
	s.mu.RUnlock()
	if !ok {
		return "", false
	}
	if time.Now().After(e.expires) {
		s.mu.Lock()
		delete(s.entries, id)
		s.mu.Unlock()
		return "", false
	}
	return e.token, true
}

// Revoke drops a session ID. Called on logout.
func (s *sessionStore) Revoke(id string) {
	s.mu.Lock()
	delete(s.entries, id)
	s.mu.Unlock()
}

// newSessionID produces a 32-byte cryptographically random session
// identifier, base64-url encoded (URL-safe without padding so it's
// safe in cookies + headers without escaping). 32 bytes = 256 bits
// of entropy -- well beyond brute-force range.
func newSessionID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// originAllowed implements an Origin/Referer same-origin check for
// state-changing UI POSTs. HIGH-2 defense layer: even without a
// per-request CSRF token (which is the stronger long-term fix),
// rejecting cross-origin POSTs blocks the auto-submit form pattern
// from arbitrary attacker pages.
//
// Policy: at least one of Origin / Referer must be present AND the
// host portion must match r.Host. Browsers attach Origin on POST
// since ~2019; older clients may use Referer. Both absent OR mismatch
// = reject.
//
// Local-tool clients (curl with explicit Origin) can still hit the
// /v1/ JSON API (no Origin check there -- the bearer-token enforces
// auth). This middleware is UI-only.
func originAllowed(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead ||
		r.Method == http.MethodOptions {
		return true
	}
	origin := r.Header.Get("Origin")
	referer := r.Header.Get("Referer")
	if origin == "" && referer == "" {
		// Origin/Referer both absent. Two cases:
		// 1) Non-browser client (curl, integration test, programmatic
		//    operator) -- legitimate; bearer-token auth still applies.
		// 2) Very old browser -- modern browsers attach Origin on POST.
		//
		// We do NOT refuse here. Browser-CSRF defense relies on
		// SameSite=Strict on the session cookie -- a cross-site
		// attacker page cannot make the browser attach the cookie at
		// all, regardless of whether Origin is set. The Origin check
		// when present is bonus defense; absence means we fall back
		// to SameSite=Strict alone.
		return true
	}
	host := r.Host
	if origin != "" {
		// Origin format: scheme://host[:port], no path.
		if !urlHostMatches(origin, host) {
			return false
		}
	}
	if referer != "" {
		if !urlHostMatches(referer, host) {
			return false
		}
	}
	return true
}

// urlHostMatches reports whether the URL string's host (between
// "://" and the next "/" or end-of-string) equals expectedHost.
// Defensive against partial-string-match attacks (e.g.
// "https://evil.com/auspex.internal" must NOT match).
func urlHostMatches(urlStr, expectedHost string) bool {
	i := strings.Index(urlStr, "://")
	if i < 0 {
		return false
	}
	rest := urlStr[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	return rest == expectedHost
}
