package gate

import (
	"crypto/ed25519"
	"fmt"

	"github.com/jeranaias/auspex/internal/policy"
)

// AmendmentAuthorityCheck verifies that every amendment receipt on
// the loaded policy is attributable to the engagement's
// authorizing official.
//
// Two modes, picked at construction:
//
//  1. Structural (v0.x default; back-compat): only AOIdentity is
//     set on the config. Each receipt must have a non-empty
//     Signature and a SignedBy that matches AOIdentity. This
//     catches a forged identity but cannot detect a forged
//     signature value because the canonical amendment bytes are
//     not reconstructable from the receipt alone.
//
//  2. Cryptographic (PR 6.5+): AOPublicKeyPEM is populated AND a
//     non-nil AmendmentResolver is supplied. For each receipt,
//     the resolver returns the canonical YAML bytes of the
//     amendment by ID, and the check re-verifies the receipt's
//     Signature against the AO's public key over those bytes
//     using policy.VerifyAmendmentSignature. A forged
//     Signature value is detected; a tampered amendment body is
//     detected; a missing amendment in the store is detected.
//
// The check is per-policy-load semantics, not per-request:
// receipts don't change between requests on a loaded gate.
// Implementation caches the verdict on construction so
// per-request cost is O(1).
type AmendmentAuthorityCheck struct {
	cfg     policy.AmendmentAuthorityCheckConfig
	verdict Result
}

// AmendmentResolver loads the canonical YAML bytes of an amendment
// by ID. Production deployments back this with the
// amendmentstore.Store; tests inject a fixed map. nil means "no
// resolver wired" — the check stays in structural mode.
type AmendmentResolver interface {
	ResolveAmendment(amendmentID string) ([]byte, error)
}

// NewAmendmentAuthorityCheck constructs the check, evaluating
// receipts once. resolver may be nil to keep the check in
// structural-only mode.
func NewAmendmentAuthorityCheck(cfg policy.AmendmentAuthorityCheckConfig, receipts []policy.AmendmentReceipt) *AmendmentAuthorityCheck {
	return NewAmendmentAuthorityCheckWithResolver(cfg, receipts, nil)
}

// NewAmendmentAuthorityCheckWithResolver constructs the check
// with a resolver. When the resolver and AOPublicKeyPEM are both
// available, the check upgrades to cryptographic mode.
func NewAmendmentAuthorityCheckWithResolver(cfg policy.AmendmentAuthorityCheckConfig, receipts []policy.AmendmentReceipt, resolver AmendmentResolver) *AmendmentAuthorityCheck {
	c := &AmendmentAuthorityCheck{cfg: cfg}
	c.verdict = c.compute(receipts, resolver)
	return c
}

// Name returns the check identifier.
func (AmendmentAuthorityCheck) Name() string { return "AmendmentAuthorityCheck" }

// Evaluate returns the cached construction-time verdict.
func (c *AmendmentAuthorityCheck) Evaluate(_ Request) Result {
	return c.verdict
}

// compute walks receipts once, applying the strongest verification
// the configuration permits.
func (c *AmendmentAuthorityCheck) compute(receipts []policy.AmendmentReceipt, resolver AmendmentResolver) Result {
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
		// Engagement compiled without an AO identity (older
		// policies or test fixtures). Allow with a soft note;
		// policy.Lint should have flagged this earlier.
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

	// Decide the verification mode for this load. Crypto mode
	// requires both AOPublicKeyPEM in config AND a non-nil
	// resolver; either missing falls back to structural.
	var aoPub ed25519.PublicKey
	cryptoMode := false
	var keyParseErr error
	if c.cfg.AOPublicKeyPEM != "" && resolver != nil {
		pub, err := policy.LoadPublicKeyFromPEM([]byte(c.cfg.AOPublicKeyPEM))
		if err != nil {
			keyParseErr = err
		} else {
			aoPub = ed25519.PublicKey(pub)
			cryptoMode = true
		}
	}

	if keyParseErr != nil {
		// A configured-but-malformed AO public key is a
		// federally-defensible refuse: we shouldn't accept
		// receipts when the trust anchor doesn't parse.
		return Result{
			Decision: DecisionRefuse,
			Reason:   "AMENDMENT_AO_KEY_INVALID",
			Check:    c.Name(),
			Detail: map[string]any{
				"message": "authorizing_official.public_key did not parse: " + keyParseErr.Error(),
			},
		}
	}

	expectedAO := c.cfg.AOIdentity

	for i, r := range receipts {
		// Structural rules apply in BOTH modes.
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

		if !cryptoMode {
			continue
		}

		// Crypto mode: re-verify the signature.
		amendBytes, err := resolver.ResolveAmendment(r.AmendmentID)
		if err != nil {
			return Result{
				Decision: DecisionRefuse,
				Reason:   "AMENDMENT_RESOLVE_FAILED",
				Check:    c.Name(),
				Detail: map[string]any{
					"receipt_index": i,
					"amendment_id":  r.AmendmentID,
					"shape":         string(r.Shape),
					"message":       "amendment store could not resolve amendment for re-verification: " + err.Error(),
				},
			}
		}
		amendment, err := policy.ParseAmendment(amendBytes)
		if err != nil {
			return Result{
				Decision: DecisionRefuse,
				Reason:   "AMENDMENT_PARSE_FAILED",
				Check:    c.Name(),
				Detail: map[string]any{
					"receipt_index": i,
					"amendment_id":  r.AmendmentID,
					"shape":         string(r.Shape),
					"message":       fmt.Sprintf("stored amendment did not parse: %v", err),
				},
			}
		}
		// Belt-and-suspenders: receipt and stored amendment must
		// agree on amendment_id. A mismatched ID is a tampering
		// attempt at the store layer.
		if amendment.AmendmentID != r.AmendmentID {
			return Result{
				Decision: DecisionRefuse,
				Reason:   "AMENDMENT_ID_MISMATCH",
				Check:    c.Name(),
				Detail: map[string]any{
					"receipt_index":   i,
					"amendment_id":    r.AmendmentID,
					"resolved_id":     amendment.AmendmentID,
					"message":         "stored amendment ID does not match receipt's amendment_id",
				},
			}
		}
		if err := policy.VerifyAmendmentSignature(amendment, aoPub); err != nil {
			return Result{
				Decision: DecisionRefuse,
				Reason:   "AMENDMENT_SIGNATURE_INVALID",
				Check:    c.Name(),
				Detail: map[string]any{
					"receipt_index": i,
					"amendment_id":  r.AmendmentID,
					"shape":         string(r.Shape),
					"message":       fmt.Sprintf("Ed25519 signature did not verify against AO public key: %v", err),
				},
			}
		}
	}

	mode := "structural"
	if cryptoMode {
		mode = "cryptographic"
	}
	return Result{
		Decision: DecisionAllow,
		Reason:   "ALL_RECEIPTS_VERIFIED",
		Check:    c.Name(),
		Detail: map[string]any{
			"receipts": len(receipts),
			"mode":     mode,
		},
	}
}
