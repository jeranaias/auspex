package gate

import (
	"time"

	"github.com/thornveil-ai/auspex/internal/commitment"
	"github.com/thornveil-ai/auspex/internal/policy"
)

// ContinuingConsentCheck escalates requests at or above the configured
// risk-tier threshold when no operator commitment receipt has been
// presented within the rolling consent window.
//
// This is the federal continuous-monitoring requirement made executable.
// For T4+ operations, an authorized engagement is not enough — the
// operator must demonstrate active presence by re-signing a fresh
// receipt every RevalidateEverySeconds. Long-running automated agents
// can't drift past their human's awareness; if the operator goes home,
// the agent's authority lapses inside the next window.
//
// The check does NOT verify receipt signatures here; verification is
// ToolCallInspectorCheck's job. ContinuingConsentCheck only counts
// "is there at least one receipt SignedAt within the window?" — the
// rest of the pipeline handles cryptographic validity.
//
// Decision matrix:
//
//	tier <= threshold                                  → allow (consent not required)
//	tier > threshold + receipt within window           → allow
//	tier > threshold + no receipt within window        → escalate
type ContinuingConsentCheck struct {
	cfg policy.ContinuingConsentCheckConfig
}

// NewContinuingConsentCheck constructs a ContinuingConsentCheck from policy config.
func NewContinuingConsentCheck(cfg policy.ContinuingConsentCheckConfig) *ContinuingConsentCheck {
	return &ContinuingConsentCheck{cfg: cfg}
}

// Name returns the check identifier.
func (ContinuingConsentCheck) Name() string { return "ContinuingConsentCheck" }

// Evaluate enforces continuing consent for high-tier requests.
func (c *ContinuingConsentCheck) Evaluate(req Request) Result {
	threshold := RiskTier(c.cfg.RevalidateAtTierAbove)
	thresholdRank := tierRank(threshold)
	requestRank := tierRank(req.RiskTier)

	// Tier at or below threshold: continuous consent not required.
	if thresholdRank == 0 || requestRank <= thresholdRank {
		return Result{
			Decision: DecisionAllow,
			Reason:   "CONSENT_NOT_REQUIRED",
			Check:    c.Name(),
			Detail: map[string]any{
				"tier":      string(req.RiskTier),
				"threshold": string(threshold),
			},
		}
	}

	// Above threshold: require at least one receipt within window.
	at := req.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	windowSec := c.cfg.RevalidateEverySeconds
	if windowSec <= 0 {
		windowSec = 1800 // 30 min default
	}
	cutoff := at.Add(-time.Duration(windowSec) * time.Second)

	freshReceipt := findFreshReceipt(req.Commitments, cutoff, at)
	if freshReceipt == nil {
		return Result{
			Decision: DecisionEscalate,
			Reason:   "CONTINUING_CONSENT_REQUIRED",
			Check:    c.Name(),
			Detail: map[string]any{
				"message":      "no operator consent receipt within rolling window — operator must re-sign before proceeding",
				"tier":         string(req.RiskTier),
				"threshold":    string(threshold),
				"window_sec":   windowSec,
				"window_start": cutoff.Format(time.RFC3339),
				"window_end":   at.Format(time.RFC3339),
			},
		}
	}

	return Result{
		Decision: DecisionAllow,
		Reason:   "CONSENT_FRESH",
		Check:    c.Name(),
		Detail: map[string]any{
			"tier":           string(req.RiskTier),
			"threshold":      string(threshold),
			"receipt_id":     freshReceipt.CommitmentID,
			"receipt_signer": freshReceipt.SignedBy,
			"receipt_at":     freshReceipt.SignedAt.Format(time.RFC3339),
			"window_sec":     windowSec,
		},
	}
}

// findFreshReceipt returns the most-recently-signed receipt within the
// rolling window. Receipts SignedAt before cutoff are stale; receipts
// SignedAt after the window's `at` (clock skew or test fixture) are
// also rejected — a future-dated receipt indicates either a misconfigured
// clock or a forged claim, neither of which we honor.
func findFreshReceipt(receipts []*commitment.Receipt, cutoff, at time.Time) *commitment.Receipt {
	var freshest *commitment.Receipt
	for _, r := range receipts {
		if r == nil {
			continue
		}
		if r.SignedAt.Before(cutoff) {
			continue
		}
		if r.SignedAt.After(at) {
			continue
		}
		if freshest == nil || r.SignedAt.After(freshest.SignedAt) {
			freshest = r
		}
	}
	return freshest
}
