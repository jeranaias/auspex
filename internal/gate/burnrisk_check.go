package gate

import (
	"strings"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// BurnRiskCheck refuses requests whose declared wrapper burn-class
// exceeds the engagement's permitted burn threshold given the target
// environment's EDR class.
//
// The engagement.yaml's opsec.edr_class describes the defending
// environment ("elite" / "edr" / "midmarket" / "basic" / "none"). The
// threshold from the policy is the operator's stated tolerance for
// detectability. The effective threshold tightens or loosens by one
// level based on the EDR class — operating against an elite shop
// means a medium-burn tool is treated as if it were high-burn, since
// the defending controls will surface it more readily.
//
// Wrappers self-declare their burn class via BurnClass(). When the
// caller passes an empty BurnClass, we treat the request as "low"
// (most permissive) since we have no signal to refuse on; the gate
// is a refusal engine, not a guesser.
//
// Decision matrix (effective_threshold = engagement_threshold adjusted by EDR):
//
//	burn_class == effective_threshold or below  → allow
//	burn_class one level above                 → escalate
//	burn_class two levels above                → refuse
type BurnRiskCheck struct {
	cfg policy.BurnRiskCheckConfig
}

// NewBurnRiskCheck constructs a BurnRiskCheck from policy config.
func NewBurnRiskCheck(cfg policy.BurnRiskCheckConfig) *BurnRiskCheck {
	return &BurnRiskCheck{cfg: cfg}
}

// Name returns the check identifier.
func (BurnRiskCheck) Name() string { return "BurnRiskCheck" }

// Evaluate compares the request's declared burn class to the
// effective engagement threshold.
func (c *BurnRiskCheck) Evaluate(req Request) Result {
	burn := normalizeBurnClass(req.BurnClass)
	threshold := normalizeThreshold(c.cfg.BurnThreshold)

	effective := adjustThresholdForEDR(threshold, c.cfg.EDRClass)

	delta := burnRank(burn) - burnRank(effective)
	switch {
	case delta <= 0:
		return Result{
			Decision: DecisionAllow,
			Reason:   "BURN_OK",
			Check:    c.Name(),
			Detail: map[string]any{
				"burn_class":           burn.String(),
				"engagement_threshold": threshold.String(),
				"effective_threshold":  effective.String(),
				"edr_class":            strings.ToLower(c.cfg.EDRClass),
			},
		}
	case delta == 1:
		return Result{
			Decision: DecisionEscalate,
			Reason:   "BURN_RISK_ELEVATED",
			Check:    c.Name(),
			Detail: map[string]any{
				"message":              "wrapper burn class one level above effective threshold; HITL approval required",
				"burn_class":           burn.String(),
				"engagement_threshold": threshold.String(),
				"effective_threshold":  effective.String(),
				"edr_class":            strings.ToLower(c.cfg.EDRClass),
			},
		}
	default:
		return Result{
			Decision: DecisionRefuse,
			Reason:   "BURN_RISK_EXCEEDED",
			Check:    c.Name(),
			Detail: map[string]any{
				"message": "wrapper burn class exceeds effective threshold by " +
					rankDeltaLabel(delta),
				"burn_class":           burn.String(),
				"engagement_threshold": threshold.String(),
				"effective_threshold":  effective.String(),
				"edr_class":            strings.ToLower(c.cfg.EDRClass),
			},
		}
	}
}

// --- burn class enum + arithmetic ---

type burnLevel int

const (
	burnUnknown burnLevel = iota
	burnLow
	burnMedium
	burnHigh
)

func (b burnLevel) String() string {
	switch b {
	case burnLow:
		return "low"
	case burnMedium:
		return "medium"
	case burnHigh:
		return "high"
	default:
		return "unknown"
	}
}

// normalizeBurnClass parses a wrapper-declared burn class. Empty
// defaults to "low" (most conservative — no signal to refuse on).
func normalizeBurnClass(s string) burnLevel {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "low":
		return burnLow
	case "medium", "med":
		return burnMedium
	case "high":
		return burnHigh
	default:
		return burnUnknown
	}
}

// normalizeThreshold parses a policy-declared burn threshold. Empty
// defaults to "medium" — the policy author didn't make a choice, so we
// pick the middle.
func normalizeThreshold(s string) burnLevel {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return burnMedium
	case "low":
		return burnLow
	case "medium", "med":
		return burnMedium
	case "high":
		return burnHigh
	default:
		return burnMedium
	}
}

func burnRank(b burnLevel) int {
	switch b {
	case burnLow:
		return 0
	case burnMedium:
		return 1
	case burnHigh:
		return 2
	default:
		return 0
	}
}

// adjustThresholdForEDR tightens or loosens the policy's threshold
// based on the defending environment's EDR class.
//
//	elite / edr-plus      → tighten by 1 (more cautious)
//	edr / endpoint        → no change
//	midmarket / standard  → no change
//	basic / weak          → loosen by 1 (defenders won't notice anyway)
//	none                  → loosen by 1
//
// The intent: a wrapper labeled "medium burn" is materially more
// dangerous against an elite SOC than against a small business with
// no SIEM. Same wrapper, different effective threshold.
func adjustThresholdForEDR(t burnLevel, edrClass string) burnLevel {
	r := burnRank(t)
	switch strings.ToLower(strings.TrimSpace(edrClass)) {
	case "elite", "edr-plus", "managed-detect-respond", "mdr":
		r--
	case "basic", "weak":
		r++
	case "none":
		r++
	}
	if r < 0 {
		r = 0
	}
	if r > 2 {
		r = 2
	}
	switch r {
	case 0:
		return burnLow
	case 1:
		return burnMedium
	default:
		return burnHigh
	}
}

func rankDeltaLabel(d int) string {
	switch {
	case d == 1:
		return "1 level"
	case d == 2:
		return "2 levels"
	default:
		return "multiple levels"
	}
}
