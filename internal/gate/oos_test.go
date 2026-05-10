package gate

import (
	"testing"

	"github.com/jeranaias/auspex/internal/policy"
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
	}
	for in, want := range cases {
		got := classifyTarget(in)
		if got != want {
			t.Errorf("classifyTarget(%q): got %d, want %d", in, got, want)
		}
	}
}
