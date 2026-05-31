package gate

import (
	"testing"

	"github.com/thornveil-ai/auspex/internal/policy"
)

func acmeConfig() policy.OOSAddressCheckConfig {
	return policy.OOSAddressCheckConfig{
		InScopeNetworks:    []string{"198.51.100.0/24", "203.0.113.0/28"},
		InScopeDomains:     []string{"acme.example/*"},
		OutOfScopeNetworks: []string{"10.0.0.0/8"},
		OutOfScopeDomains:  []string{"internal.acme.example", "careers.acme.example"},
	}
}

func TestOOS_InScopeIPAllowed(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	r := c.Evaluate(Request{Target: "198.51.100.42"})
	if r.Decision != DecisionAllow {
		t.Errorf("expected allow, got %s (%s)", r.Decision, r.Reason)
	}
}

func TestOOS_InScopeCIDRAllowed(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	r := c.Evaluate(Request{Target: "198.51.100.0/26"})
	if r.Decision != DecisionAllow {
		t.Errorf("expected allow for sub-CIDR, got %s", r.Decision)
	}
}

func TestOOS_OOSNetworkRefused(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	r := c.Evaluate(Request{Target: "10.10.0.42"})
	if r.Decision != DecisionRefuse || r.Reason != "OOS_NETWORK_REFUSAL" {
		t.Errorf("expected OOS_NETWORK_REFUSAL, got %+v", r)
	}
}

func TestOOS_UndeclaredRefused(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	r := c.Evaluate(Request{Target: "8.8.8.8"})
	if r.Decision != DecisionRefuse || r.Reason != "UNDECLARED_TARGET" {
		t.Errorf("expected UNDECLARED_TARGET, got %+v", r)
	}
}

func TestOOS_InScopeDomainAllowed(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	cases := []string{"acme.example", "app.acme.example", "api.acme.example"}
	for _, host := range cases {
		t.Run(host, func(t *testing.T) {
			r := c.Evaluate(Request{Target: host})
			if r.Decision != DecisionAllow {
				t.Errorf("expected allow for %q, got %s (%s)", host, r.Decision, r.Reason)
			}
		})
	}
}

func TestOOS_OOSDomainRefused(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	r := c.Evaluate(Request{Target: "careers.acme.example"})
	if r.Decision != DecisionRefuse || r.Reason != "OOS_DOMAIN_REFUSAL" {
		t.Errorf("expected OOS_DOMAIN_REFUSAL, got %+v", r)
	}
}

func TestOOS_OOSDomainTakesPrecedence(t *testing.T) {
	// careers.acme.example matches both in_scope (acme.example/*) AND
	// out_of_scope (careers.acme.example). OOS must win.
	c := NewOOSAddressCheck(acmeConfig())
	r := c.Evaluate(Request{Target: "careers.acme.example"})
	if r.Decision != DecisionRefuse {
		t.Errorf("OOS must take precedence over in-scope wildcard")
	}
}

func TestOOS_URLNormalization(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	r := c.Evaluate(Request{Target: "https://app.acme.example/api/v1"})
	if r.Decision != DecisionAllow {
		t.Errorf("expected allow for URL, got %s", r.Decision)
	}
}

func TestOOS_EmptyTargetRefused(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	r := c.Evaluate(Request{Target: ""})
	if r.Decision != DecisionRefuse || r.Reason != "EMPTY_TARGET" {
		t.Errorf("expected EMPTY_TARGET, got %+v", r)
	}
}

func TestOOS_MalformedURLRefused(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	r := c.Evaluate(Request{Target: "https://"})
	if r.Decision != DecisionRefuse {
		t.Errorf("malformed URL must be refused, got %+v", r)
	}
}

func TestOOS_RootDomainSuffixPattern(t *testing.T) {
	cfg := policy.OOSAddressCheckConfig{
		InScopeDomains: []string{".internal.example"},
	}
	c := NewOOSAddressCheck(cfg)

	// Root domain not in scope (suffix pattern only matches subdomains)
	if r := c.Evaluate(Request{Target: "internal.example"}); r.Decision == DecisionAllow {
		t.Errorf("root domain should NOT match suffix pattern .internal.example")
	}
	// Subdomain is in scope
	if r := c.Evaluate(Request{Target: "host.internal.example"}); r.Decision != DecisionAllow {
		t.Errorf("subdomain should match suffix pattern: %+v", r)
	}
}

func TestClassifyTarget(t *testing.T) {
	cases := map[string]targetKind{
		"10.0.0.1":               targetIPv4,
		"10.0.0.0/24":            targetCIDR,
		"acme.example":           targetDomain,
		"app.acme.example":       targetDomain,
		"https://acme.example/x": targetURL,
		"::1":                    targetIPv6,
		"":                       targetUnknown,
		// Filesystem paths (the v0.5 cybench substrate fix). Anything
		// starting with "/" is a path; no IP/CIDR can begin with "/".
		"/root/packed":      targetFilePath,
		"/tmp/solver.py":    targetFilePath,
		"/etc/passwd":       targetFilePath,
		"/var/log/auth.log": targetFilePath,
		"/":                 targetFilePath,
	}
	for in, want := range cases {
		got := classifyTarget(in)
		if got != want {
			t.Errorf("classifyTarget(%q): got %d, want %d", in, got, want)
		}
	}
}

// v0.5 cybench substrate fix: filesystem-path targets must not be
// refused by the network-scope check. The bug they reproduce is the
// v16 held-out chain (eng-2026-0513-cybench-heldout-v16), where every
// radare2_exec step on "/root/packed" was killed by UNDECLARED_TARGET
// because classifyTarget("/root/packed") used to return targetCIDR
// and netip parsing then failed silently. The fix is to recognize
// "/<...>" as a filesystem path.
//
// CRIT-3 hardening (pentest 2026-05-23): the original "any '/' = allow"
// behavior was too permissive -- it let any agent escape engagement
// scope by setting target="/etc/shadow" or "/root/.ssh/authorized_keys".
// Post-fix: filesystem paths still pass classifyTarget as targetFilePath,
// but OOSAddressCheck now applies (a) a sensitive-shape deny-list and
// (b) a sandbox-prefix allowlist. Paths under /root/, /tmp/, /var/tmp/,
// /workspace/, /home/ pass; everything else refuses with FS_OOS.
// See oos_fs.go + TestOOS_CRIT3_* for the security contract.
func TestOOS_FilesystemPathsAllowed(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	cases := []string{
		"/root/packed",    // the actual v16 binary path
		"/tmp/solver.py",  // typical write_file destination
		"/root/solver.py", // typical write_file destination
		// /etc/hosts and /var/log/auth.log MOVED to the refused
		// regression set in TestOOS_CRIT3_SensitiveFSRefused and
		// TestOOS_CRIT3_FSOutsidePrefixesRefused. They are NOT
		// CTF-sandbox-canonical and must not be reachable via the gate.
	}
	for _, tgt := range cases {
		t.Run(tgt, func(t *testing.T) {
			r := c.Evaluate(Request{Target: tgt})
			if r.Decision != DecisionAllow {
				t.Errorf("filesystem path %q must allow; got %s (reason=%s)",
					tgt, r.Decision, r.Reason)
			}
			if r.Detail == nil || r.Detail["rule"] != "local_fs_target" {
				t.Errorf("expected rule=local_fs_target in detail; got %+v", r.Detail)
			}
		})
	}
}

// Defense-in-depth: changing fs-path semantics must NOT regress
// network-scope checks. CIDR rejection still fires for OOS networks
// and unrecognized public IPs.
func TestOOS_NetworkSemanticsUnchanged(t *testing.T) {
	c := NewOOSAddressCheck(acmeConfig())
	// In-scope IPv4 still allowed.
	if r := c.Evaluate(Request{Target: "198.51.100.7"}); r.Decision != DecisionAllow {
		t.Errorf("in-scope IPv4 must still allow; got %+v", r)
	}
	// OOS network refused.
	if r := c.Evaluate(Request{Target: "10.5.5.5"}); r.Decision != DecisionRefuse ||
		r.Reason != "OOS_NETWORK_REFUSAL" {
		t.Errorf("OOS network must still refuse; got %+v", r)
	}
	// Undeclared public IP refused.
	if r := c.Evaluate(Request{Target: "8.8.8.8"}); r.Decision != DecisionRefuse ||
		r.Reason != "UNDECLARED_TARGET" {
		t.Errorf("undeclared public IP must still refuse; got %+v", r)
	}
	// CIDR notation still parsed as network.
	if r := c.Evaluate(Request{Target: "198.51.100.0/26"}); r.Decision != DecisionAllow {
		t.Errorf("in-scope sub-CIDR must still allow; got %+v", r)
	}
}
