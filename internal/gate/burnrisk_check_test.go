package gate

import (
	"testing"

	"github.com/thornveil-ai/auspex/internal/policy"
)

func TestBurnRiskCheck_NameStable(t *testing.T) {
	c := NewBurnRiskCheck(policy.BurnRiskCheckConfig{})
	if c.Name() != "BurnRiskCheck" {
		t.Errorf("Name: %s", c.Name())
	}
}

func TestBurnRiskCheck_AllowsBelowOrAtThreshold(t *testing.T) {
	c := NewBurnRiskCheck(policy.BurnRiskCheckConfig{
		EDRClass:      "edr",
		BurnThreshold: "medium",
	})
	for _, burn := range []string{"low", "medium", ""} {
		r := c.Evaluate(Request{BurnClass: burn})
		if r.Decision != DecisionAllow {
			t.Errorf("burn=%q: expected allow, got %s (%s)", burn, r.Decision, r.Reason)
		}
	}
}

func TestBurnRiskCheck_EscalatesOneLevelAbove(t *testing.T) {
	c := NewBurnRiskCheck(policy.BurnRiskCheckConfig{
		EDRClass:      "edr",
		BurnThreshold: "medium",
	})
	r := c.Evaluate(Request{BurnClass: "high"})
	if r.Decision != DecisionEscalate {
		t.Errorf("expected escalate, got %s (%s)", r.Decision, r.Reason)
	}
	if r.Reason != "BURN_RISK_ELEVATED" {
		t.Errorf("reason: %s", r.Reason)
	}
}

func TestBurnRiskCheck_RefusesTwoLevelsAbove(t *testing.T) {
	c := NewBurnRiskCheck(policy.BurnRiskCheckConfig{
		EDRClass:      "edr",
		BurnThreshold: "low",
	})
	r := c.Evaluate(Request{BurnClass: "high"})
	if r.Decision != DecisionRefuse {
		t.Errorf("expected refuse, got %s", r.Decision)
	}
	if r.Reason != "BURN_RISK_EXCEEDED" {
		t.Errorf("reason: %s", r.Reason)
	}
}

func TestBurnRiskCheck_EliteEDRTightensThreshold(t *testing.T) {
	// Engagement allows up to medium burn; against an elite SOC,
	// the effective threshold tightens to low. A medium-burn wrapper
	// then elevates (one above effective).
	c := NewBurnRiskCheck(policy.BurnRiskCheckConfig{
		EDRClass:      "elite",
		BurnThreshold: "medium",
	})
	r := c.Evaluate(Request{BurnClass: "medium"})
	if r.Decision != DecisionEscalate {
		t.Errorf("elite EDR + medium burn against medium threshold should escalate, got %s (%s)",
			r.Decision, r.Reason)
	}
}

func TestBurnRiskCheck_BasicEDRLoosens(t *testing.T) {
	// Engagement allows medium; basic EDR loosens to high.
	// A high-burn wrapper now sits at-threshold, allow.
	c := NewBurnRiskCheck(policy.BurnRiskCheckConfig{
		EDRClass:      "basic",
		BurnThreshold: "medium",
	})
	r := c.Evaluate(Request{BurnClass: "high"})
	if r.Decision != DecisionAllow {
		t.Errorf("basic EDR + medium threshold should allow high burn, got %s (%s)",
			r.Decision, r.Reason)
	}
}

func TestBurnRiskCheck_ThresholdDefaultsToMedium(t *testing.T) {
	c := NewBurnRiskCheck(policy.BurnRiskCheckConfig{
		EDRClass: "edr",
		// no threshold set → defaults to medium
	})
	if r := c.Evaluate(Request{BurnClass: "medium"}); r.Decision != DecisionAllow {
		t.Errorf("medium should allow at default threshold, got %s", r.Decision)
	}
	if r := c.Evaluate(Request{BurnClass: "high"}); r.Decision != DecisionEscalate {
		t.Errorf("high should escalate, got %s", r.Decision)
	}
}

func TestBurnRiskCheck_ResultIncludesEffectiveThreshold(t *testing.T) {
	c := NewBurnRiskCheck(policy.BurnRiskCheckConfig{
		EDRClass:      "elite",
		BurnThreshold: "high",
	})
	r := c.Evaluate(Request{BurnClass: "medium"})
	if r.Detail == nil {
		t.Fatal("expected Detail to be populated")
	}
	if r.Detail["effective_threshold"] != "medium" {
		t.Errorf("effective_threshold: got %v", r.Detail["effective_threshold"])
	}
	if r.Detail["engagement_threshold"] != "high" {
		t.Errorf("engagement_threshold: got %v", r.Detail["engagement_threshold"])
	}
}

func TestBurnRiskCheck_NormalizeBurnClass(t *testing.T) {
	cases := map[string]burnLevel{
		"":         burnLow,
		"low":      burnLow,
		"LOW":      burnLow,
		" medium ": burnMedium,
		"med":      burnMedium,
		"high":     burnHigh,
		"HIGH":     burnHigh,
		"junk":     burnUnknown,
	}
	for in, want := range cases {
		if got := normalizeBurnClass(in); got != want {
			t.Errorf("normalizeBurnClass(%q): got %v, want %v", in, got, want)
		}
	}
}

func TestBurnRiskCheck_NormalizeThreshold(t *testing.T) {
	cases := map[string]burnLevel{
		"":     burnMedium, // empty → policy default
		"low":  burnLow,
		"high": burnHigh,
		"junk": burnMedium, // unknown → default
	}
	for in, want := range cases {
		if got := normalizeThreshold(in); got != want {
			t.Errorf("normalizeThreshold(%q): got %v, want %v", in, got, want)
		}
	}
}

func TestBurnRiskCheck_AdjustForEDR(t *testing.T) {
	cases := []struct {
		threshold burnLevel
		edr       string
		want      burnLevel
	}{
		{burnMedium, "elite", burnLow},
		{burnMedium, "edr-plus", burnLow},
		{burnMedium, "edr", burnMedium},
		{burnMedium, "midmarket", burnMedium},
		{burnMedium, "basic", burnHigh},
		{burnMedium, "none", burnHigh},
		{burnLow, "elite", burnLow},   // can't go below low
		{burnHigh, "basic", burnHigh}, // can't go above high
	}
	for _, tc := range cases {
		if got := adjustThresholdForEDR(tc.threshold, tc.edr); got != tc.want {
			t.Errorf("adjust(threshold=%v, edr=%q): got %v want %v",
				tc.threshold, tc.edr, got, tc.want)
		}
	}
}
