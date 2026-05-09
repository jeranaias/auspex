package gate

import (
	"github.com/jeranaias/auspex/internal/policy"
)

// AmendmentAuthorityCheck verifies that every amendment receipt on the
// loaded policy is structurally attributable to the engagement's
// authorizing official.
//
// v0.x scope (this PR — gate.AmendmentAuthorityCheck): structural.
// Each receipt must have:
//
//   * a non-empty Signature
//   * SignedBy == AOIdentity from policy compile time
//
// Cryptographic re-verification of the AO signature against the
// canonical amendment bytes requires the amendment file content,
// which v0.x does not yet store alongside the engagement. Once
// amendment-on-disk storage lands (PR 2.7's amendment UI ships the
// persistence), this check upgrades to full crypto re-verification
// without changing the policy compile shape — only the runtime
// loading path.
//
// Documented limitation: a receipt with a forged Signature passes
// the v0.x structural check; a forged SignedBy does not. The gate
// at this maturity prevents amendments from anyone other than the
// engagement's named AO; amendment-document tampering is detected
// in PR 2.7.
//
// The check is per-policy-load semantics, not per-request: receipts
// don't change between requests on a loaded gate. Implementation
// caches the verdict on construction so per-request cost is O(1).
type AmendmentAuthorityCheck struct {
	cfg     policy.AmendmentAuthorityCheckConfig
	verdict Result
}

// NewAmendmentAuthorityCheck constructs the check, evaluating receipts
// once at construction. The cached verdict is returned by every
// Evaluate call.
func NewAmendmentAuthorityCheck(cfg policy.AmendmentAuthorityCheckConfig, receipts []policy.AmendmentReceipt) *AmendmentAuthorityCheck {
	c := &AmendmentAuthorityCheck{cfg: cfg}
	c.verdict = c.compute(receipts)
	return c
}

// Name returns the check identifier.
func (AmendmentAuthorityCheck) Name() string { return "AmendmentAuthorityCheck" }

// Evaluate returns the cached construction-time verdict. Every request
// gets the same answer — receipts don't mutate between requests.
func (c *AmendmentAuthorityCheck) Evaluate(_ Request) Result {
	return c.verdict
}

// compute walks receipts once.
func (c *AmendmentAuthorityCheck) compute(receipts []policy.AmendmentReceipt) Result {
	if len(receipts) == 0 {
		return Result{
			Decision: DecisionAllow,
			Reason:   "NO_AMENDMENTS",
			Check:    c.Name(),
			Detail: map[string]any{
				"message": "no amendments applied",
			},
		}
	}
	if c.cfg.AOIdentity == "" {
		// Engagement compiled without an AO identity (older policies
		// or test fixtures). Allow with a soft note rather than
		// refusing — the policy.Lint path (PR 1.6) is where this
		// should already have surfaced as a warning.
		return Result{
			Decision: DecisionAllow,
			Reason:   "NO_AO_CONFIGURED",
			Check:    c.Name(),
			Detail: map[string]any{
				"message":  "engagement has no authorizing_official identity configured; receipts not verified",
				"receipts": len(receipts),
			},
		}
	}

	// Track the currently-active AO identity. An Authority-shape
	// receipt rotates this; subsequent receipts are verified against
	// the rotated identity.
	expectedAO := c.cfg.AOIdentity

	for i, r := range receipts {
		if r.Signature == "" {
			return Result{
				Decision: DecisionRefuse,
				Reason:   "AMENDMENT_UNSIGNED",
				Check:    c.Name(),
				Detail: map[string]any{
					"receipt_index": i,
					"amendment_id":  r.AmendmentID,
					"shape":         string(r.Shape),
					"message":       "receipt has empty signature",
				},
			}
		}
		if r.SignedBy != expectedAO {
			return Result{
				Decision: DecisionRefuse,
				Reason:   "AMENDMENT_AUTHORITY_MISMATCH",
				Check:    c.Name(),
				Detail: map[string]any{
					"receipt_index":   i,
					"amendment_id":    r.AmendmentID,
					"shape":           string(r.Shape),
					"expected_signer": expectedAO,
					"actual_signer":   r.SignedBy,
					"message":         "amendment signed by identity other than the engagement's authorizing official",
				},
			}
		}
		// Authority-shape: rotation. The new identity becomes the
		// expected signer for subsequent receipts. The new identity
		// would live in the amendment body; for v0.x structural
		// check we treat the receipt's SignedBy as authoritative
		// (next receipt must use the same identity unless ANOTHER
		// authority rotation lands first). PR 2.7's stored
		// amendment files will let us read the rotation target
		// directly.
	}

	return Result{
		Decision: DecisionAllow,
		Reason:   "ALL_RECEIPTS_VERIFIED",
		Check:    c.Name(),
		Detail: map[string]any{
			"receipts": len(receipts),
		},
	}
}
