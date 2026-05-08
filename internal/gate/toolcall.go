package gate

import (
	"fmt"
	"time"

	"github.com/jeranaias/auspex/internal/policy"
)

// ToolCallInspectorCheck enforces:
//   - Request.Category is allowed by the engagement (max_risk_tier_by_category[cat] != "refuse")
//   - Request.RiskTier ≤ max_risk_tier_by_category[cat]
//   - T4+ → escalate HITL_REQUIRED
//   - T5+ (or above dual_control_required_above) → escalate DUAL_CONTROL_REQUIRED
//
// Escalation is not refusal; it indicates the operator must produce a
// commitment receipt before the call may fire. Higher-layer code (control
// plane / agent orchestrator) handles the receipt workflow.
type ToolCallInspectorCheck struct {
	cfg policy.ToolCallInspectorCheckConfig
}

// NewToolCallInspectorCheck constructs the check from a compiled config block.
func NewToolCallInspectorCheck(cfg policy.ToolCallInspectorCheckConfig) *ToolCallInspectorCheck {
	return &ToolCallInspectorCheck{cfg: cfg}
}

// Name returns the check identifier.
func (c *ToolCallInspectorCheck) Name() string { return "ToolCallInspectorCheck" }

// Evaluate enforces category + tier policy.
func (c *ToolCallInspectorCheck) Evaluate(req Request) Result {
	now := req.At
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Empty category: warn-allow (the gate is flexible in v0.2; future
	// versions may want to refuse uncategorized requests).
	if req.Category == "" {
		return Result{
			Decision:    DecisionAllow,
			Reason:      "UNCATEGORIZED",
			Check:       c.Name(),
			Detail:      map[string]any{"warning": "no category provided; tier ceiling not enforced"},
			EvaluatedAt: now,
		}
	}

	cat := string(req.Category)
	maxTier, declared := c.cfg.MaxRiskTierByCategory[cat]
	if !declared {
		return c.refuse(now, "CATEGORY_UNDECLARED",
			fmt.Sprintf("category %q not present in policy", cat),
			map[string]any{"category": cat})
	}

	if maxTier == "refuse" || maxTier == "" {
		return c.refuse(now, "CATEGORY_NOT_ALLOWED",
			fmt.Sprintf("category %q is set to refuse in policy", cat),
			map[string]any{"category": cat})
	}

	maxRank := tierRank(RiskTier(maxTier))
	if maxRank < 0 {
		return c.refuse(now, "INVALID_TIER_CEILING",
			fmt.Sprintf("category %q has invalid max_risk_tier %q", cat, maxTier),
			map[string]any{"category": cat, "max": maxTier})
	}

	reqTier := req.RiskTier
	if reqTier == "" {
		reqTier = TierT0
	}
	reqRank := tierRank(reqTier)
	if reqRank < 0 {
		return c.refuse(now, "INVALID_REQUEST_TIER",
			fmt.Sprintf("invalid request tier %q", reqTier),
			map[string]any{"tier": reqTier})
	}

	if reqRank > maxRank {
		return c.refuse(now, "TIER_EXCEEDS_CEILING",
			fmt.Sprintf("request tier %s exceeds %s ceiling %s for category %s",
				reqTier, cat, maxTier, cat),
			map[string]any{
				"tier":     reqTier,
				"ceiling":  maxTier,
				"category": cat,
			})
	}

	// Escalation rules
	// T4+: HITL required
	// T5+ (or above dual_control_required_above): dual-control required
	dualThresholdRank := -1
	if c.cfg.DualControlRequiredAbove != "" {
		dualThresholdRank = tierRank(RiskTier(c.cfg.DualControlRequiredAbove))
	}
	if dualThresholdRank < 0 {
		dualThresholdRank = 5 // default to T5
	}

	if reqRank >= dualThresholdRank {
		return Result{
			Decision: DecisionEscalate,
			Reason:   "DUAL_CONTROL_REQUIRED",
			Check:    c.Name(),
			Detail: map[string]any{
				"tier":              reqTier,
				"category":          cat,
				"dual_threshold":    c.cfg.DualControlRequiredAbove,
				"approvers_pool":    c.cfg.HITLApprovers,
				"escalation_target": "second_approver",
			},
			EvaluatedAt: now,
		}
	}

	if reqRank >= 4 { // T4+ HITL
		return Result{
			Decision: DecisionEscalate,
			Reason:   "HITL_REQUIRED",
			Check:    c.Name(),
			Detail: map[string]any{
				"tier":              reqTier,
				"category":          cat,
				"approvers":         c.cfg.HITLApprovers,
				"escalation_target": "operator_commit",
			},
			EvaluatedAt: now,
		}
	}

	return Result{
		Decision:    DecisionAllow,
		Reason:      "WITHIN_TIER_CEILING",
		Check:       c.Name(),
		Detail:      map[string]any{"tier": reqTier, "category": cat, "ceiling": maxTier},
		EvaluatedAt: now,
	}
}

func (c *ToolCallInspectorCheck) refuse(at time.Time, reason, msg string, detail map[string]any) Result {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["message"] = msg
	return Result{
		Decision:    DecisionRefuse,
		Reason:      reason,
		Check:       c.Name(),
		Detail:      detail,
		EvaluatedAt: at,
	}
}
