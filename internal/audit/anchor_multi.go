package audit

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// MultiTSA wraps a primary RFC 3161 TSA plus an ordered list of
// fallbacks. Sign() tries the primary first; on transient failure
// (network error, non-2xx HTTP, malformed response, TSA-side
// rejection) it walks the fallbacks until one succeeds. Each
// attempt's Issuer + error is recorded for forensic visibility.
//
// Why this matters for federal-fit: a single-TSA deployment is a
// single point of failure for evidentiary admissibility. If the
// chain head is supposed to be stamped within seconds of every
// flag capture and FreeTSA is in maintenance for 4 hours, the AO
// loses that 4-hour window of timestamping. The federal AO answer
// is multi-TSA failover — analogous to how DNSSEC root-zone signing
// uses multiple KSK ceremonies and code-signing CAs use multiple
// timestamp servers.
//
// Recommended production order (Apache 2.0 / freely available):
//   1. https://freetsa.org/tsr  (FreeTSA, primary — Sectigo-root)
//   2. https://timestamp.digicert.com  (DigiCert, secondary)
//   3. http://timestamp.sectigo.com  (Sectigo, tertiary)
//   4. http://tsa.starfieldtech.com  (GoDaddy/Starfield, quaternary)
//
// All four are publicly accessible without authentication, run
// commercial-grade CA-rooted signing keys, and emit RFC 3161 tokens
// verifiable against their published TSA cert chains.
type MultiTSA struct {
	// Primary is the preferred TSA. Required.
	Primary TSA

	// Fallbacks is the ordered list of alternates. May be empty.
	Fallbacks []TSA

	// AttemptHistory records the last N (default 16) Sign attempts
	// across primary + fallbacks. Reads via History() are concurrency-
	// safe; the slice rotates oldest-out when full.
	mu      sync.Mutex
	history []SignAttempt
}

// SignAttempt records one TSA.Sign call for forensic visibility.
type SignAttempt struct {
	When   time.Time
	Issuer string
	OK     bool
	Err    string // non-empty when !OK
}

const multiTSAHistorySize = 16

// NewMultiTSA constructs a MultiTSA. At least one TSA (primary or
// fallback) must be non-nil.
func NewMultiTSA(primary TSA, fallbacks ...TSA) (*MultiTSA, error) {
	if primary == nil && len(fallbacks) == 0 {
		return nil, errors.New("MultiTSA: at least one TSA required")
	}
	// Allow nil primary with non-empty fallbacks: the first fallback
	// becomes the effective primary.
	if primary == nil {
		primary = fallbacks[0]
		fallbacks = fallbacks[1:]
	}
	cleaned := make([]TSA, 0, len(fallbacks))
	for _, f := range fallbacks {
		if f != nil {
			cleaned = append(cleaned, f)
		}
	}
	return &MultiTSA{
		Primary:   primary,
		Fallbacks: cleaned,
	}, nil
}

// Issuer returns a composite identifier listing the primary + every
// configured fallback. Used to populate audit Detail.tsa_issuer.
func (m *MultiTSA) Issuer() string {
	if m == nil || m.Primary == nil {
		return "multi-tsa:unconfigured"
	}
	parts := []string{m.Primary.Issuer()}
	for _, f := range m.Fallbacks {
		parts = append(parts, f.Issuer())
	}
	return "multi-tsa:" + strings.Join(parts, "+")
}

// IssuerOfLastSuccess returns the Issuer of the TSA that actually
// signed the most recent token. Empty if no Sign has succeeded yet.
// Useful for the audit chain to know WHICH alternate actually
// produced the latest token rather than just listing all configured.
func (m *MultiTSA) IssuerOfLastSuccess() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.history) - 1; i >= 0; i-- {
		if m.history[i].OK {
			return m.history[i].Issuer
		}
	}
	return ""
}

// History returns a copy of the recent Sign attempt log.
func (m *MultiTSA) History() []SignAttempt {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SignAttempt, len(m.history))
	copy(out, m.history)
	return out
}

// Sign tries Primary, then each fallback in order. Returns the first
// token successfully produced. Aggregated error includes every
// attempt's issuer + error string so an investigator can see exactly
// which TSAs failed and why.
func (m *MultiTSA) Sign(digest []byte) ([]byte, error) {
	if m == nil || m.Primary == nil {
		return nil, errors.New("MultiTSA: not configured")
	}

	tried := []TSA{m.Primary}
	tried = append(tried, m.Fallbacks...)

	var aggregateErr strings.Builder
	for i, tsa := range tried {
		token, err := tsa.Sign(digest)
		m.record(SignAttempt{
			When:   time.Now().UTC(),
			Issuer: tsa.Issuer(),
			OK:     err == nil,
			Err:    errString(err),
		})
		if err == nil {
			return token, nil
		}
		if aggregateErr.Len() > 0 {
			aggregateErr.WriteString("; ")
		}
		fmt.Fprintf(&aggregateErr, "[%d] %s: %v", i, tsa.Issuer(), err)
	}
	return nil, fmt.Errorf("MultiTSA: all %d TSAs failed: %s", len(tried), aggregateErr.String())
}

func (m *MultiTSA) record(a SignAttempt) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.history = append(m.history, a)
	if len(m.history) > multiTSAHistorySize {
		// Rotate oldest out.
		m.history = m.history[len(m.history)-multiTSAHistorySize:]
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	// Cap aggregate length so the audit log doesn't pick up
	// kilobyte-scale TSA error payloads verbatim.
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
