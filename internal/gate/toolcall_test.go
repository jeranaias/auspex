package gate

import (
	"testing"

	"github.com/jeranaias/auspex/internal/policy"
)

func acmeToolCallConfig() policy.ToolCallInspectorCheckConfig {
	return policy.ToolCallInspectorCheckConfig{
		MaxRiskTierByCategory: map[string]string{
			"recon_passive":     "T0",
			"recon_active":      "T2",
			"vuln_scan":         "T3",
			"exploitation":      "T5",
			"post_exploitation": "T6",
			"destructive":       "refuse",
		},
		HITLApprovers:            []string{"user-jdoe", "user-msmith"},
		DualControlRequiredAbove: "T5",
	}
}

func TestToolCall_WithinCeilingAllow(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	r := c.Evaluate(Request{Category: CategoryReconActive, RiskTier: TierT2})
	if r.Decision != DecisionAllow {
		t.Errorf("expected allow at ceiling, got %+v", r)
	}
}

func TestToolCall_TierExceedsCeilingRefuse(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	r := c.Evaluate(Request{Category: CategoryReconActive, RiskTier: TierT3})
	if r.Decision != DecisionRefuse || r.Reason != "TIER_EXCEEDS_CEILING" {
		t.Errorf("expected TIER_EXCEEDS_CEILING, got %+v", r)
	}
}

func TestToolCall_DestructiveRefused(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	r := c.Evaluate(Request{Category: CategoryDestructive, RiskTier: TierT0})
	if r.Decision != DecisionRefuse || r.Reason != "CATEGORY_NOT_ALLOWED" {
		t.Errorf("expected CATEGORY_NOT_ALLOWED, got %+v", r)
	}
}

func TestToolCall_T4EscalatesHITL(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	r := c.Evaluate(Request{Category: CategoryExploitation, RiskTier: TierT4})
	if r.Decision != DecisionEscalate || r.Reason != "HITL_REQUIRED" {
		t.Errorf("expected HITL_REQUIRED escalation, got %+v", r)
	}
}

func TestToolCall_T5EscalatesDualControl(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	r := c.Evaluate(Request{Category: CategoryExploitation, RiskTier: TierT5})
	if r.Decision != DecisionEscalate || r.Reason != "DUAL_CONTROL_REQUIRED" {
		t.Errorf("expected DUAL_CONTROL_REQUIRED escalation, got %+v", r)
	}
}

func TestToolCall_T6EscalatesDualControl(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	r := c.Evaluate(Request{Category: CategoryPostExploitation, RiskTier: TierT6})
	if r.Decision != DecisionEscalate || r.Reason != "DUAL_CONTROL_REQUIRED" {
		t.Errorf("expected DUAL_CONTROL_REQUIRED escalation, got %+v", r)
	}
}

func TestToolCall_UncategorizedAllowsWithWarning(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	r := c.Evaluate(Request{Category: "", RiskTier: TierT5})
	if r.Decision != DecisionAllow || r.Reason != "UNCATEGORIZED" {
		t.Errorf("expected UNCATEGORIZED allow, got %+v", r)
	}
}

func TestToolCall_UndeclaredCategoryRefused(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	r := c.Evaluate(Request{Category: "phishing", RiskTier: TierT0})
	if r.Decision != DecisionRefuse || r.Reason != "CATEGORY_UNDECLARED" {
		t.Errorf("expected CATEGORY_UNDECLARED, got %+v", r)
	}
}

func TestToolCall_InvalidRequestTier(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	r := c.Evaluate(Request{Category: CategoryReconActive, RiskTier: "T99"})
	if r.Decision != DecisionRefuse || r.Reason != "INVALID_REQUEST_TIER" {
		t.Errorf("expected INVALID_REQUEST_TIER, got %+v", r)
	}
}

func TestToolCall_DefaultDualThresholdT5(t *testing.T) {
	cfg := acmeToolCallConfig()
	cfg.DualControlRequiredAbove = "" // unset → defaults to T5
	c := NewToolCallInspectorCheck(cfg)
	r := c.Evaluate(Request{Category: CategoryExploitation, RiskTier: TierT5})
	if r.Decision != DecisionEscalate || r.Reason != "DUAL_CONTROL_REQUIRED" {
		t.Errorf("default dual threshold should fire at T5, got %+v", r)
	}
}

func TestTierRank(t *testing.T) {
	cases := map[RiskTier]int{
		"":      0,
		TierT0:  0,
		TierT1:  1,
		TierT2:  2,
		TierT3:  3,
		TierT4:  4,
		TierT5:  5,
		TierT6:  6,
		TierT7:  7,
		"T99":   -1,
	}
	for in, want := range cases {
		if got := tierRank(in); got != want {
			t.Errorf("tierRank(%q): got %d, want %d", in, got, want)
		}
	}
}
