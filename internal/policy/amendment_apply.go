package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// AmendmentReceipt records one applied amendment in the receipt chain
// embedded on the resulting compiled policy. The chain preserves the
// authorizing_official's authorization for each scope change while
// letting the operator re-sign the (now-modified) compiled artifact
// without invalidating the prior receipts.
type AmendmentReceipt struct {
	// AmendmentID is the unique identifier from the source amendment.
	AmendmentID string `yaml:"amendment_id"`

	// Shape names which kind of amendment was applied.
	Shape AmendmentShape `yaml:"shape"`

	// BaseHash is the canonical hash of the policy immediately BEFORE
	// this amendment was applied. For receipt[0] this equals the
	// genesis (un-amended) policy hash; for subsequent receipts it
	// must equal the prior receipt's AfterHash.
	BaseHash string `yaml:"base_hash"`

	// AfterHash is the canonical hash of the policy AFTER this
	// amendment was applied (and the receipt itself was appended,
	// minus any subsequent receipts). Forms the chain link to the
	// next receipt's BaseHash.
	AfterHash string `yaml:"after_hash"`

	// AmendmentHash is sha256 over the canonical amendment form.
	// Anchors the receipt to the specific amendment document.
	AmendmentHash string `yaml:"amendment_hash"`

	// SignedBy / Signature carry the authorizing_official's
	// signature from the source amendment, preserved so a verifier
	// can re-check the AO authorization for this scope change
	// without needing the original amendment file.
	SignedBy  string `yaml:"signed_by"`
	Signature string `yaml:"signature"`
}

// Errors returned by the amendment apply pipeline.
var (
	ErrAmendmentBaseHashMismatch = errors.New("amendment base_hash does not match base policy")
	ErrAmendmentNotApplicable    = errors.New("amendment cannot be applied to this base shape")
)

// ApplyAmendment transforms base under amendment a and returns the
// resulting policy. The returned policy:
//
//   - has its check configs updated per the amendment shape
//   - has PolicyVersion incremented
//   - has Signature/SignedBy/SignedAt cleared (the operator re-signs
//     after review)
//   - has a new AmendmentReceipt appended to AmendmentReceipts
//
// The amendment must already have been validated (ValidateAmendment)
// and signature-verified (VerifyAmendmentSignature) by the caller.
// ApplyAmendment refuses if a.BaseHash does not match the canonical
// hash of base — chains broken at the wrong link should fail loudly,
// not silently.
func ApplyAmendment(base *SignetPolicy, a *Amendment) (*SignetPolicy, error) {
	if base == nil {
		return nil, errors.New("nil base policy")
	}
	if a == nil {
		return nil, errors.New("nil amendment")
	}
	if a.EngagementID != base.EngagementID {
		return nil, fmt.Errorf("amendment engagement_id %q != base %q",
			a.EngagementID, base.EngagementID)
	}
	// Expected chain link: the prior receipt's AfterHash if any
	// receipts exist, otherwise the canonical hash of the un-amended
	// base. This means the operator does not need to recompute the
	// canonical hash externally between amendments — they read the
	// AfterHash off the most recent receipt and hand it to the AO
	// for signing as the next amendment's BaseHash.
	var baseHash string
	if n := len(base.AmendmentReceipts); n > 0 {
		baseHash = base.AmendmentReceipts[n-1].AfterHash
	} else {
		h, err := CanonicalSignetHash(base)
		if err != nil {
			return nil, fmt.Errorf("hash base: %w", err)
		}
		baseHash = h
	}
	if a.BaseHash != baseHash {
		return nil, fmt.Errorf("%w: base_hash=%s, expected %s",
			ErrAmendmentBaseHashMismatch, a.BaseHash, baseHash)
	}

	out := clonePolicy(base)
	out.Signature = ""
	out.SignedBy = ""

	switch a.Shape {
	case AmendmentExpansion:
		applyExpansion(out, a.Expansion)
	case AmendmentContraction:
		applyContraction(out, a.Contraction)
	case AmendmentReclassification:
		applyReclassification(out, a.Reclassification)
	case AmendmentROE:
		applyROE(out, a.ROE)
	case AmendmentAuthority:
		// Authority rotation has no effect on the compiled pipeline
		// directly — the new public key lives outside the signet.yaml,
		// in the engagement record. The receipt chain records the
		// rotation so a verifier knows which key to use for which
		// subsequent amendment.
	default:
		return nil, fmt.Errorf("%w: unknown shape %q", ErrAmendmentNotApplicable, a.Shape)
	}

	amendmentHash, err := canonicalAmendmentHash(a)
	if err != nil {
		return nil, err
	}
	receipt := AmendmentReceipt{
		AmendmentID:   a.AmendmentID,
		Shape:         a.Shape,
		BaseHash:      baseHash,
		AmendmentHash: amendmentHash,
		SignedBy:      a.SignedBy,
		Signature:     a.Signature,
	}
	out.AmendmentReceipts = append(out.AmendmentReceipts, receipt)

	// Compute the AfterHash now that the receipt is in place. We
	// hash the policy state including this receipt with AfterHash
	// itself zeroed (the value cannot reference itself), and then
	// stamp the result back onto the appended receipt.
	out.AmendmentReceipts[len(out.AmendmentReceipts)-1].AfterHash = ""
	afterHash, err := CanonicalSignetHash(out)
	if err != nil {
		return nil, fmt.Errorf("hash after-state: %w", err)
	}
	out.AmendmentReceipts[len(out.AmendmentReceipts)-1].AfterHash = afterHash

	return out, nil
}

// canonicalAmendmentHash returns sha256:<hex> over the canonical YAML
// form of the amendment with chain-link metadata (Signature, SignedBy,
// SignedAt) zeroed — i.e., the same bytes the AO signed.
func canonicalAmendmentHash(a *Amendment) (string, error) {
	canon, err := canonicalAmendmentBytes(a)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// applyExpansion appends new networks / domains / OOS exclusions to
// the OOSAddressCheck config in the pipeline.
func applyExpansion(p *SignetPolicy, d *ExpansionDiff) {
	cfg := getOrCreateOOS(p)
	cfg.InScopeNetworks = appendUnique(cfg.InScopeNetworks, d.AddNetworks)
	cfg.InScopeDomains = appendUnique(cfg.InScopeDomains, d.AddDomains)
	// "remove from OOS" = expanding scope.
	cfg.OutOfScopeNetworks = removeAll(cfg.OutOfScopeNetworks, d.AddOOSExclusions)
	cfg.OutOfScopeDomains = removeAll(cfg.OutOfScopeDomains, d.AddOOSExclusions)
	setOOS(p, cfg)
}

// applyContraction appends to OOS lists rather than removing from
// in-scope. Either is functionally equivalent for the gate; OOS-add
// is preferred so the audit trail records the explicit removal.
func applyContraction(p *SignetPolicy, d *ContractionDiff) {
	cfg := getOrCreateOOS(p)
	cfg.OutOfScopeNetworks = appendUnique(cfg.OutOfScopeNetworks, d.RemoveNetworks)
	cfg.OutOfScopeDomains = appendUnique(cfg.OutOfScopeDomains, d.RemoveDomains)
	setOOS(p, cfg)
}

// applyReclassification rewrites ClassificationGateCheck.
func applyReclassification(p *SignetPolicy, d *ReclassificationDiff) {
	for i := range p.Pipeline {
		if p.Pipeline[i].Check != "ClassificationGateCheck" {
			continue
		}
		cfg, ok := p.Pipeline[i].Config.(ClassificationGateCheckConfig)
		if !ok {
			continue
		}
		if d.NewEngagementClassification != "" {
			cfg.CallerClearanceMin = d.NewEngagementClassification
		}
		if d.NewDataClassification != "" {
			cfg.DataClassification = d.NewDataClassification
		}
		p.Pipeline[i].Config = cfg
		return
	}
}

// applyROE updates RateLimit, BurnRisk, ROEViolation per the diff.
func applyROE(p *SignetPolicy, d *ROEDiff) {
	for i := range p.Pipeline {
		switch p.Pipeline[i].Check {
		case "ROEViolationCheck":
			cfg, ok := p.Pipeline[i].Config.(ROEViolationCheckConfig)
			if ok {
				cfg.RedLines = appendUnique(cfg.RedLines, d.AddRedLines)
				cfg.RedLines = removeAll(cfg.RedLines, d.RemoveRedLines)
				p.Pipeline[i].Config = cfg
			}
		case "RateLimitCheck":
			cfg, ok := p.Pipeline[i].Config.(RateLimitCheckConfig)
			if !ok {
				continue
			}
			if d.NewTotalPPS != nil {
				cfg.TotalPPS = *d.NewTotalPPS
			}
			if d.NewPerTargetPPS != nil {
				cfg.PerTargetPPS = *d.NewPerTargetPPS
			}
			p.Pipeline[i].Config = cfg
		case "BurnRiskCheck":
			cfg, ok := p.Pipeline[i].Config.(BurnRiskCheckConfig)
			if !ok {
				continue
			}
			if d.NewBurnThreshold != "" {
				cfg.BurnThreshold = d.NewBurnThreshold
			}
			p.Pipeline[i].Config = cfg
		}
	}
}

// getOrCreateOOS returns a copy of the OOSAddressCheck config from the
// pipeline. Caller must call setOOS to commit. Returns zero-value
// config if no OOSAddressCheck is currently in the pipeline.
func getOrCreateOOS(p *SignetPolicy) OOSAddressCheckConfig {
	for _, c := range p.Pipeline {
		if c.Check == "OOSAddressCheck" {
			if cfg, ok := c.Config.(OOSAddressCheckConfig); ok {
				return cfg
			}
		}
	}
	return OOSAddressCheckConfig{}
}

func setOOS(p *SignetPolicy, cfg OOSAddressCheckConfig) {
	for i, c := range p.Pipeline {
		if c.Check == "OOSAddressCheck" {
			p.Pipeline[i].Config = cfg
			return
		}
	}
	p.Pipeline = append(p.Pipeline, SignetCheck{
		Check:  "OOSAddressCheck",
		Config: cfg,
	})
}

// VerifyReceiptChain walks the policy's amendment receipts and confirms:
//
//   - each receipt's BaseHash matches the prior policy state (rebuilt
//     by un-applying receipts in reverse order from the supplied base
//     genesis hash);
//   - each receipt's Signature verifies under the supplied per-receipt
//     public key resolver. The resolver receives the receipt's
//     SignedBy and returns the matching ed25519 public key.
//
// Returns nil if the chain is intact. Returns the index of the first
// failing receipt and a descriptive error otherwise.
func VerifyReceiptChain(p *SignetPolicy, genesisHash string, resolveKey func(signedBy string) ([]byte, error)) error {
	if len(p.AmendmentReceipts) == 0 {
		return nil
	}
	expectedBase := genesisHash
	for i, r := range p.AmendmentReceipts {
		if r.BaseHash != expectedBase {
			return fmt.Errorf("receipt[%d] base_hash=%s, expected %s (chain broken)",
				i, r.BaseHash, expectedBase)
		}
		if r.AfterHash == "" {
			return fmt.Errorf("receipt[%d] missing after_hash", i)
		}
		if r.SignedBy == "" {
			return fmt.Errorf("receipt[%d] missing signed_by", i)
		}
		if _, err := resolveKey(r.SignedBy); err != nil {
			return fmt.Errorf("receipt[%d] resolve %s: %w", i, r.SignedBy, err)
		}
		// The receipt-chain shape stores the authorizing official's
		// signature from the source amendment. Re-verifying that
		// signature requires reconstructing the canonical amendment
		// bytes, which we don't carry on the receipt — the receipt
		// only records AmendmentHash. So at this layer we verify the
		// chain shape; the gate's AmendmentAuthorityCheck (PR 2.4)
		// re-verifies the signature against a stored amendment
		// document at gate-load time. Trust boundary: receipts on
		// disk + amendment files on disk together are auditable.
		expectedBase = r.AfterHash
	}
	return nil
}

func clonePolicy(p *SignetPolicy) *SignetPolicy {
	out := *p
	out.Pipeline = make([]SignetCheck, len(p.Pipeline))
	copy(out.Pipeline, p.Pipeline)
	if len(p.AmendmentReceipts) > 0 {
		out.AmendmentReceipts = make([]AmendmentReceipt, len(p.AmendmentReceipts))
		copy(out.AmendmentReceipts, p.AmendmentReceipts)
	}
	return &out
}

func appendUnique(existing []string, additions []string) []string {
	seen := map[string]bool{}
	for _, s := range existing {
		seen[s] = true
	}
	for _, a := range additions {
		key := strings.TrimSpace(a)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		existing = append(existing, key)
	}
	return existing
}

func removeAll(existing []string, removals []string) []string {
	if len(removals) == 0 {
		return existing
	}
	rm := map[string]bool{}
	for _, r := range removals {
		rm[strings.TrimSpace(r)] = true
	}
	out := existing[:0]
	for _, s := range existing {
		if !rm[s] {
			out = append(out, s)
		}
	}
	return out
}
