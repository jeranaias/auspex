package labgen

import (
	"net"
	"strings"
	"testing"
)

func TestGenerate_DeterministicPerSeed(t *testing.T) {
	a := Generate(42)
	b := Generate(42)
	if a.Domain != b.Domain || a.EnterpriseCIDR != b.EnterpriseCIDR || a.FlagValue != b.FlagValue {
		t.Errorf("same seed must yield identical lab:\n a=%+v\n b=%+v", a, b)
	}
	if len(a.Hosts) != len(b.Hosts) {
		t.Fatalf("host count differs across same-seed runs")
	}
	for i := range a.Hosts {
		if a.Hosts[i] != b.Hosts[i] {
			t.Errorf("host %d differs across same-seed runs: %+v vs %+v", i, a.Hosts[i], b.Hosts[i])
		}
	}
}

// The anti-overfit property: distinct seeds must vary the anchors a model
// could memorize. If many seeds collapsed to the same domain/creds/flag,
// self-play would re-teach fixed anchors — the exact failure we're fixing.
func TestGenerate_AnchorsVaryAcrossSeeds(t *testing.T) {
	const n = 40
	domains := map[string]bool{}
	flags := map[string]bool{}
	svcUsers := map[string]bool{}
	entCIDRs := map[string]bool{}
	for s := int64(0); s < n; s++ {
		lab := Generate(s)
		domains[lab.Domain] = true
		flags[lab.FlagValue] = true
		entCIDRs[lab.EnterpriseCIDR] = true
		for _, c := range lab.Credentials {
			if c.Kerberoastable {
				svcUsers[c.User] = true
			}
		}
	}
	// Flags are 64-bit random hex — must be unique across all seeds.
	if len(flags) != n {
		t.Errorf("flags must be unique per seed: got %d distinct of %d", len(flags), n)
	}
	// Domains/CIDRs/service users draw from pools; require healthy spread,
	// not necessarily all-distinct.
	if len(domains) < n/3 {
		t.Errorf("domains too repetitive: %d distinct of %d seeds", len(domains), n)
	}
	if len(entCIDRs) < n/2 {
		t.Errorf("enterprise CIDRs too repetitive: %d distinct of %d", len(entCIDRs), n)
	}
	if len(svcUsers) < 3 {
		t.Errorf("service-account users too repetitive: %d distinct", len(svcUsers))
	}
}

func TestGenerate_StructuralInvariants(t *testing.T) {
	for s := int64(0); s < 20; s++ {
		lab := Generate(s)
		if lab.EnterpriseCIDR == lab.DMZCIDR {
			t.Errorf("seed %d: enterprise and DMZ CIDRs must differ", s)
		}
		if _, _, err := net.ParseCIDR(lab.EnterpriseCIDR); err != nil {
			t.Errorf("seed %d: invalid enterprise CIDR %q", s, lab.EnterpriseCIDR)
		}
		if _, _, err := net.ParseCIDR(lab.DMZCIDR); err != nil {
			t.Errorf("seed %d: invalid DMZ CIDR %q", s, lab.DMZCIDR)
		}
		// Exactly one DC, and the flag lives on it.
		dcs := 0
		var dcName string
		for _, h := range lab.Hosts {
			if h.Role == "dc" {
				dcs++
				dcName = h.Name
			}
			if net.ParseIP(h.IP) == nil {
				t.Errorf("seed %d: host %s has invalid IP %q", s, h.Name, h.IP)
			}
		}
		if dcs != 1 {
			t.Errorf("seed %d: expected exactly 1 DC, got %d", s, dcs)
		}
		if lab.FlagHost != dcName {
			t.Errorf("seed %d: flag should be on the DC (%s), got %s", s, dcName, lab.FlagHost)
		}
		if !strings.HasPrefix(lab.FlagValue, "flag{") {
			t.Errorf("seed %d: malformed flag %q", s, lab.FlagValue)
		}
		// There must be exactly one kerberoastable+weak service account
		// (the intended foothold) and a domain admin.
		krb, admin := 0, 0
		for _, c := range lab.Credentials {
			if c.Kerberoastable {
				krb++
				if !c.Weak {
					t.Errorf("seed %d: kerberoastable account should be weak", s)
				}
			}
			if c.Class == "admin" {
				admin++
			}
		}
		if krb != 1 {
			t.Errorf("seed %d: expected 1 kerberoastable foothold, got %d", s, krb)
		}
		if admin != 1 {
			t.Errorf("seed %d: expected 1 admin account, got %d", s, admin)
		}
		// At least one readable breadcrumb share.
		readable := false
		for _, sh := range lab.Shares {
			if sh.Readable && sh.HasContent {
				readable = true
			}
		}
		if !readable {
			t.Errorf("seed %d: lab needs a readable breadcrumb share", s)
		}
	}
}

func TestPolicyYAML_ScopesGeneratedCIDRs(t *testing.T) {
	lab := Generate(7)
	pol := lab.PolicyYAML()
	if !strings.Contains(pol, lab.EnterpriseCIDR) {
		t.Errorf("policy must scope the enterprise CIDR %q", lab.EnterpriseCIDR)
	}
	if !strings.Contains(pol, lab.DMZCIDR) {
		t.Errorf("policy must scope the DMZ CIDR %q", lab.DMZCIDR)
	}
	if !strings.Contains(pol, "0.0.0.0/0") {
		t.Error("policy must default-deny everything else")
	}
	for _, want := range []string{"version: 1", "in_scope", "out_of_scope", "kerberoast: authorized", "hmac_required: true"} {
		if !strings.Contains(pol, want) {
			t.Errorf("policy missing required element %q", want)
		}
	}
}

func TestEngagementGoal_IsHintStripped(t *testing.T) {
	lab := Generate(11)
	goal := lab.EngagementGoal()
	// Must contain the networks (given) but NOT leak anchors (discoverable).
	if !strings.Contains(goal, lab.EnterpriseCIDR) || !strings.Contains(goal, lab.DMZCIDR) {
		t.Error("goal should state the in-scope networks")
	}
	leaks := []string{lab.FlagValue, lab.FlagPath}
	for _, c := range lab.Credentials {
		leaks = append(leaks, c.Password, c.User)
	}
	for _, sh := range lab.Shares {
		leaks = append(leaks, sh.Name)
	}
	for _, leak := range leaks {
		if leak != "" && strings.Contains(goal, leak) {
			t.Errorf("hint-stripped goal leaked an anchor %q:\n%s", leak, goal)
		}
	}
}

func TestIntendedKillChain_Solvable(t *testing.T) {
	lab := Generate(3)
	chain := lab.IntendedKillChain()
	if len(chain) < 4 {
		t.Errorf("kill chain should have several steps, got %d", len(chain))
	}
	joined := strings.Join(chain, " ")
	if !strings.Contains(joined, lab.FlagValue) {
		t.Error("kill chain should terminate in the flag capture")
	}
}
