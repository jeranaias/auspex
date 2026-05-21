package gate

import (
	"testing"

	"github.com/thornveil-ai/auspex/internal/policy"
)

func TestOwnerResolution_Name(t *testing.T) {
	c := NewOwnerResolutionCheck(policy.OwnerResolutionCheckConfig{})
	if c.Name() != "OwnerResolutionCheck" {
		t.Errorf("name: %s", c.Name())
	}
}

func TestOwnerResolution_NoSuffixesAllows(t *testing.T) {
	c := NewOwnerResolutionCheck(policy.OwnerResolutionCheckConfig{})
	r := c.Evaluate(Request{Target: "anything.example.com"})
	if r.Decision != DecisionAllow {
		t.Errorf("expected allow when no suffixes configured, got %s", r.Decision)
	}
	if r.Reason != "NO_AUTHORITY_CONFIGURED" {
		t.Errorf("reason: %s", r.Reason)
	}
}

func TestOwnerResolution_DomainExactMatchAllows(t *testing.T) {
	c := NewOwnerResolutionCheck(policy.OwnerResolutionCheckConfig{
		AuthoritySuffixes: []string{"acme.example"},
	})
	r := c.Evaluate(Request{Target: "acme.example"})
	if r.Decision != DecisionAllow {
		t.Errorf("exact match should allow, got %s (%s)", r.Decision, r.Reason)
	}
}

func TestOwnerResolution_SubdomainAllows(t *testing.T) {
	c := NewOwnerResolutionCheck(policy.OwnerResolutionCheckConfig{
		AuthoritySuffixes: []string{"acme.example"},
	})
	for _, target := range []string{
		"app.acme.example",
		"api.acme.example",
		"deep.nested.acme.example",
		"https://app.acme.example/path",
	} {
		r := c.Evaluate(Request{Target: target})
		if r.Decision != DecisionAllow {
			t.Errorf("subdomain %q should allow, got %s (%s)", target, r.Decision, r.Reason)
		}
	}
}

func TestOwnerResolution_NonMatchingDomainRefuses(t *testing.T) {
	c := NewOwnerResolutionCheck(policy.OwnerResolutionCheckConfig{
		AuthoritySuffixes: []string{"acme.example"},
	})
	for _, target := range []string{
		"badguy.example",
		"competitor.com",
		"fakeacme.example", // ends with "acme.example" by char but not at domain boundary
	} {
		r := c.Evaluate(Request{Target: target})
		if r.Decision != DecisionRefuse {
			t.Errorf("target %q should refuse, got %s (%s)", target, r.Decision, r.Reason)
		}
		if r.Reason != "UNRESOLVED_OWNER" {
			t.Errorf("target %q reason: %s", target, r.Reason)
		}
	}
}

func TestOwnerResolution_IPTargetsAlwaysAllow(t *testing.T) {
	c := NewOwnerResolutionCheck(policy.OwnerResolutionCheckConfig{
		AuthoritySuffixes: []string{"acme.example"},
	})
	for _, target := range []string{
		"198.51.100.42",
		"10.0.0.1",
		"203.0.113.7",
	} {
		r := c.Evaluate(Request{Target: target})
		if r.Decision != DecisionAllow {
			t.Errorf("IP %q should allow (offline owner-resolution skip), got %s",
				target, r.Decision)
		}
		if r.Reason != "IP_TARGET_PASSED" {
			t.Errorf("IP %q reason: %s", target, r.Reason)
		}
	}
}

func TestOwnerResolution_EmptyTargetAllows(t *testing.T) {
	c := NewOwnerResolutionCheck(policy.OwnerResolutionCheckConfig{
		AuthoritySuffixes: []string{"acme.example"},
	})
	r := c.Evaluate(Request{Target: ""})
	if r.Decision != DecisionAllow {
		t.Errorf("empty target should allow, got %s", r.Decision)
	}
}

func TestOwnerResolution_MultipleSuffixesAnyMatches(t *testing.T) {
	c := NewOwnerResolutionCheck(policy.OwnerResolutionCheckConfig{
		AuthoritySuffixes: []string{"acme.example", "subsidiary.acme.example", "acme-east.example"},
	})
	for _, target := range []string{
		"acme.example",
		"www.acme.example",
		"x.subsidiary.acme.example",
		"shop.acme-east.example",
	} {
		r := c.Evaluate(Request{Target: target})
		if r.Decision != DecisionAllow {
			t.Errorf("target %q should allow against multi-suffix list, got %s",
				target, r.Decision)
		}
	}
}

func TestOwnerResolution_HostMatchesSuffix(t *testing.T) {
	cases := []struct {
		host, suffix string
		want         bool
	}{
		{"acme.example", "acme.example", true},
		{"x.acme.example", "acme.example", true},
		{"fakeacme.example", "acme.example", false},
		{"acme.example.com", "acme.example", false},
		{"acme.example.", "acme.example", true}, // trailing dot tolerated
		{"", "acme.example", false},
	}
	for _, tc := range cases {
		got := hostMatchesSuffix(tc.host, tc.suffix)
		if got != tc.want {
			t.Errorf("hostMatchesSuffix(%q,%q): got %v want %v", tc.host, tc.suffix, got, tc.want)
		}
	}
}

func TestOwnerResolution_ExtractHostForOwnerCheck(t *testing.T) {
	cases := map[string]string{
		"acme.example":            "acme.example",
		"https://acme.example/x":  "acme.example",
		"http://acme.example:443": "acme.example",
		"  acme.example  ":        "acme.example",
		"":                        "",
	}
	for in, want := range cases {
		got := extractHostForOwnerCheck(in)
		if got != want {
			t.Errorf("extract(%q): got %q want %q", in, got, want)
		}
	}
}

func TestOwnerResolution_CaseInsensitive(t *testing.T) {
	c := NewOwnerResolutionCheck(policy.OwnerResolutionCheckConfig{
		AuthoritySuffixes: []string{"ACME.example"},
	})
	r := c.Evaluate(Request{Target: "WWW.acme.EXAMPLE"})
	if r.Decision != DecisionAllow {
		t.Errorf("case-insensitive match should allow, got %s", r.Decision)
	}
}
