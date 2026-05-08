package gate

import (
	"fmt"
	"time"

	"github.com/jeranaias/auspex/internal/commitment"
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

	approverSet := approverSet(c.cfg.HITLApprovers)

	if reqRank >= dualThresholdRank {
		// Dual-control: require ≥ 2 valid receipts from distinct approvers.
		valid := c.validReceipts(req, approverSet, now)
		distinct := distinctSigners(valid)
		if distinct >= 2 {
			return Result{
				Decision: DecisionAllow,
				Reason:   "DUAL_CONTROL_SATISFIED",
				Check:    c.Name(),
				Detail: map[string]any{
					"tier":            reqTier,
					"category":        cat,
					"signers":         distinctSignerList(valid),
					"receipt_ids":     receiptIDs(valid),
				},
				EvaluatedAt: now,
			}
		}
		return Result{
			Decision: DecisionEscalate,
			Reason:   "DUAL_CONTROL_REQUIRED",
			Check:    c.Name(),
			Detail: map[string]any{
				"tier":                reqTier,
				"category":            cat,
				"dual_threshold":      c.cfg.DualControlRequiredAbove,
				"approvers_pool":      c.cfg.HITLApprovers,
				"escalation_target":   "second_approver",
				"valid_receipts":      len(valid),
				"distinct_signers":    distinct,
				"distinct_required":   2,
			},
			EvaluatedAt: now,
		}
	}

	if reqRank >= 4 { // T4+ HITL
		// HITL: require ≥ 1 valid receipt from any approver.
		valid := c.validReceipts(req, approverSet, now)
		if len(valid) >= 1 {
			return Result{
				Decision: DecisionAllow,
				Reason:   "HITL_SATISFIED",
				Check:    c.Name(),
				Detail: map[string]any{
					"tier":          reqTier,
					"category":      cat,
					"signer":        valid[0].SignedBy,
					"receipt_id":    valid[0].CommitmentID,
				},
				EvaluatedAt: now,
			}
		}
		return Result{
			Decision: DecisionEscalate,
			Reason:   "HITL_REQUIRED",
			Check:    c.Name(),
			Detail: map[string]any{
				"tier":              reqTier,
				"category":          cat,
				"approvers":         c.cfg.HITLApprovers,
				"escalation_target": "operator_commit",
				"valid_receipts":    len(valid),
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

// validReceipts filters req.Commitments to only those that:
//   - bind to this request (request_hash matches)
//   - signed by an approver in the policy's HITLApprovers set
//   - signature verifies against the corresponding pubkey
//   - not expired at time `now`
func (c *ToolCallInspectorCheck) validReceipts(req Request, approverSet map[string]bool, now time.Time) []*commitment.Receipt {
	if len(req.Commitments) == 0 {
		return nil
	}

	rs := commitment.RequestSummary{
		EngagementID:   policyEngagementIDFromReceipt(req),
		Tool:           req.Tool,
		Target:         req.Target,
		Action:         req.Action,
		Category:       string(req.Category),
		RiskTier:       string(req.RiskTier),
		Classification: req.Classification,
	}

	var valid []*commitment.Receipt
	for _, r := range req.Commitments {
		if r == nil {
			continue
		}
		// Must be signed by an approver in the policy's HITLApprovers list.
		if !approverSet[r.SignedBy] {
			continue
		}
		pub, ok := req.ApproverKeys[r.SignedBy]
		if !ok || pub == nil {
			continue
		}
		// Use the receipt's engagement_id (caller may not pre-populate rs.EngagementID).
		check := rs
		check.EngagementID = r.EngagementID
		if err := commitment.Verify(r, pub, commitment.VerifyOptions{
			Request: check,
			At:      now,
		}); err != nil {
			continue
		}
		valid = append(valid, r)
	}
	return valid
}

// policyEngagementIDFromReceipt is a placeholder: we don't have the
// engagement ID on the Request directly (the gate holds it on the Gate
// struct). For receipt verification, we use the receipt's own
// engagement_id; the engagement-match enforcement happens because the
// receipt's own claim must match what the approver signed.
//
// A future revision should plumb engagement_id through Request so we can
// cross-check that the request and receipt agree.
func policyEngagementIDFromReceipt(_ Request) string {
	return ""
}

// approverSet builds a set from the policy's approver list for fast lookup.
func approverSet(approvers []string) map[string]bool {
	s := make(map[string]bool, len(approvers))
	for _, a := range approvers {
		s[a] = true
	}
	return s
}

// distinctSigners counts unique SignedBy values across receipts.
func distinctSigners(receipts []*commitment.Receipt) int {
	seen := map[string]bool{}
	for _, r := range receipts {
		seen[r.SignedBy] = true
	}
	return len(seen)
}

// distinctSignerList returns the distinct signers as a slice (for audit detail).
func distinctSignerList(receipts []*commitment.Receipt) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range receipts {
		if !seen[r.SignedBy] {
			seen[r.SignedBy] = true
			out = append(out, r.SignedBy)
		}
	}
	return out
}

// receiptIDs returns the commitment IDs as a slice.
func receiptIDs(receipts []*commitment.Receipt) []string {
	out := make([]string, len(receipts))
	for i, r := range receipts {
		out[i] = r.CommitmentID
	}
	return out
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
