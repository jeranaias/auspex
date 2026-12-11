package gate

import (
	"sort"
	"strings"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// OwnerResolutionCheck verifies that the request target falls under
// the engagement's authorized authority namespace.
//
// AuthoritySuffixes are domain suffixes derived at compile time from
// the authorizing official's email domain plus the explicit in-scope
// domain list. A domain target must end with at least one suffix to
// pass; IPs and bare hostnames pass without resolution (offline-
// friendly v0.1 — DNS / WHOIS / RDAP integration is a future ramp).
//
// This is defense-in-depth: even if the OOS network rules in the
// policy contain a typo that lets through a third-party network, this
// check refuses targets whose owner isn't represented by the
// authorizing party. Empty AuthoritySuffixes treats the check as
// informational so policies still being written aren't blocked.
type OwnerResolutionCheck struct {
	cfg policy.OwnerResolutionCheckConfig
}

// NewOwnerResolutionCheck constructs an OwnerResolutionCheck from policy config.
func NewOwnerResolutionCheck(cfg policy.OwnerResolutionCheckConfig) *OwnerResolutionCheck {
	// Sort suffixes longest-first so checks against e.g.
	// ["acme.example", "subsidiary.acme.example"] match the longer
	// suffix first (informational; both would match either way).
	out := make([]string, 0, len(cfg.AuthoritySuffixes))
	for _, s := range cfg.AuthoritySuffixes {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return &OwnerResolutionCheck{cfg: policy.OwnerResolutionCheckConfig{AuthoritySuffixes: out}}
}

// Name returns the check identifier.
func (OwnerResolutionCheck) Name() string { return "OwnerResolutionCheck" }

// Evaluate compares the request target against the authority suffix set.
func (c *OwnerResolutionCheck) Evaluate(req Request) Result {
	if len(c.cfg.AuthoritySuffixes) == 0 {
		return Result{
			Decision: DecisionAllow,
			Reason:   "NO_AUTHORITY_CONFIGURED",
			Check:    "OwnerResolutionCheck",
			Detail: map[string]any{
				"message": "no authority suffixes configured; owner-resolution check informational",
			},
		}
	}

	host := strings.ToLower(extractHostForOwnerCheck(req.Target))
	if host == "" {
		return Result{
			Decision: DecisionAllow,
			Reason:   "TARGET_EMPTY",
			Check:    "OwnerResolutionCheck",
		}
	}

	// IPs pass — owner resolution requires offline RDAP/WHOIS not in
	// scope for v0.1.
	if isIPv4(host) {
		return Result{
			Decision: DecisionAllow,
			Reason:   "IP_TARGET_PASSED",
			Check:    "OwnerResolutionCheck",
			Detail:   map[string]any{"host": host},
		}
	}

	for _, suffix := range c.cfg.AuthoritySuffixes {
		if hostMatchesSuffix(host, suffix) {
			return Result{
				Decision: DecisionAllow,
				Reason:   "OWNER_RESOLVED",
				Check:    "OwnerResolutionCheck",
				Detail: map[string]any{
					"host":    host,
					"matched": suffix,
				},
			}
		}
	}

	return Result{
		Decision: DecisionRefuse,
		Reason:   "UNRESOLVED_OWNER",
		Check:    "OwnerResolutionCheck",
		Detail: map[string]any{
			"message":            "target host does not fall under any configured authority suffix",
			"host":               host,
			"authority_suffixes": c.cfg.AuthoritySuffixes,
		},
	}
}

// hostMatchesSuffix reports whether host ends with suffix at a domain
// boundary. "acme.example" matches "acme.example" and "x.acme.example";
// "fakeacme.example" does NOT match "acme.example".
func hostMatchesSuffix(host, suffix string) bool {
	host = strings.TrimSuffix(host, ".")
	suffix = strings.TrimSuffix(suffix, ".")
	if host == suffix {
		return true
	}
	if strings.HasSuffix(host, "."+suffix) {
		return true
	}
	return false
}

// extractHostForOwnerCheck strips URL scheme/path/port from a target
// string. Mirrors wrapper.normalizeTargetHost but lives in this package
// to avoid import cycles.
func extractHostForOwnerCheck(t string) string {
	t = strings.TrimSpace(t)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexByte(t, '/'); i >= 0 {
		t = t[:i]
	}
	if i := strings.IndexByte(t, ':'); i >= 0 {
		t = t[:i]
	}
	return t
}
