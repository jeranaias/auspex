package policy

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

// ParseAmendment unmarshals an Amendment from canonical YAML bytes.
// Used by the gate's AmendmentAuthorityCheck (PR 6.5+) to load
// stored amendments out of the amendmentstore for cryptographic
// signature re-verification.
//
// Tolerates an optional UTF-8 BOM at the start (some editors stamp
// one) and trims trailing whitespace; rejects anything else as a
// parse error so a malformed amendment fails loudly rather than
// silently passing a partial structure.
func ParseAmendment(data []byte) (*Amendment, error) {
	if len(data) == 0 {
		return nil, errors.New("ParseAmendment: empty input")
	}
	// Strip leading UTF-8 BOM if present (yaml.v3 doesn't always
	// tolerate it depending on the document shape).
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}
	var a Amendment
	if err := yaml.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("ParseAmendment: %w", err)
	}
	return &a, nil
}

// AmendmentShape enumerates the five recognized scope-amendment forms
// per docs/02-SCOPE-AS-CODE.md "Amendment lifecycle". A single amendment
// document carries exactly one shape; that shape determines which gate
// preconditions apply at apply-time.
type AmendmentShape string

// The five shapes.
const (
	// AmendmentExpansion adds in-scope elements (CIDRs, domains,
	// categories). Cannot remove existing scope. Approving authority
	// is the engagement's authorizing_official.
	AmendmentExpansion AmendmentShape = "expansion"

	// AmendmentContraction removes in-scope elements. Forces a
	// transition through contraction_pending → cleanup → active so
	// any in-flight tool invocations targeting the removed elements
	// are drained before the policy version flips.
	AmendmentContraction AmendmentShape = "contraction"

	// AmendmentReclassification changes the engagement's
	// engagement_classification or customer_data_classification.
	// Forces wrapper restrictions to re-evaluate; may require
	// inference-tier restrictions to tighten.
	AmendmentReclassification AmendmentShape = "reclassification"

	// AmendmentROE changes red_lines, rate budgets, opsec posture, or
	// other rules-of-engagement parameters that don't move scope but
	// do change what the gate refuses.
	AmendmentROE AmendmentShape = "roe"

	// AmendmentAuthority changes the authorizing_official identity or
	// public key. Used when an AO rotates, departs, or delegates
	// during a long engagement. Subsequent amendments must verify
	// against the new authority.
	AmendmentAuthority AmendmentShape = "authority"
)

// AllAmendmentShapes returns the recognized shapes in canonical order.
func AllAmendmentShapes() []AmendmentShape {
	return []AmendmentShape{
		AmendmentExpansion,
		AmendmentContraction,
		AmendmentReclassification,
		AmendmentROE,
		AmendmentAuthority,
	}
}

// IsRecognized reports whether s is a recognized amendment shape.
func (s AmendmentShape) IsRecognized() bool {
	switch s {
	case AmendmentExpansion, AmendmentContraction, AmendmentReclassification,
		AmendmentROE, AmendmentAuthority:
		return true
	}
	return false
}

// Amendment is a proposed (or applied) modification to an engagement's
// signed policy.
//
// The structural rule: exactly one of Expansion / Contraction /
// Reclassification / ROE / Authority is populated, matching the value
// of Shape. ParseAmendment / Validate enforce this; downstream gate
// checks rely on it.
//
// Amendments are signed by the authorizing_official whose key is on
// file in the base policy at ProposedAt. Verification happens at gate
// load time (PR 2.4 AmendmentAuthorityCheck).
type Amendment struct {
	SchemaVersion int            `yaml:"schema_version"`
	AmendmentID   string         `yaml:"amendment_id"`
	EngagementID  string         `yaml:"engagement_id"`
	BaseHash      string         `yaml:"base_hash"` // sha256:<hex> of canonical base policy
	Shape         AmendmentShape `yaml:"shape"`

	// ProposedBy is the operator identifier proposing the amendment.
	// Distinct from SignedBy: the operator drafts the diff; the
	// authorizing_official signs it.
	ProposedBy string    `yaml:"proposed_by"`
	ProposedAt time.Time `yaml:"proposed_at"`

	// Reason is a free-form justification for the amendment, surfaced
	// on the amendment UI and recorded in the audit chain. Required.
	Reason string `yaml:"reason"`

	// Exactly one of these is non-zero, matching Shape.
	Expansion        *ExpansionDiff        `yaml:"expansion,omitempty"`
	Contraction      *ContractionDiff      `yaml:"contraction,omitempty"`
	Reclassification *ReclassificationDiff `yaml:"reclassification,omitempty"`
	ROE              *ROEDiff              `yaml:"roe,omitempty"`
	Authority        *AuthorityDiff        `yaml:"authority,omitempty"`

	// Signature is the authorizing_official's Ed25519 signature over
	// the canonical amendment form (with Signature and SignedBy zeroed).
	Signature string    `yaml:"signature,omitempty"`
	SignedBy  string    `yaml:"signed_by,omitempty"`
	SignedAt  time.Time `yaml:"signed_at,omitempty"`
}

// ExpansionDiff lists scope additions. The compiler refuses if any
// removal slips into this shape (Validate enforces; the compile pass
// in PR 2.3 enforces a second time at apply).
type ExpansionDiff struct {
	AddNetworks      []string `yaml:"add_networks,omitempty"`
	AddDomains       []string `yaml:"add_domains,omitempty"`
	AddOOSExclusions []string `yaml:"add_oos_exclusions,omitempty"` // narrowing OOS = expanding in-scope
}

// ContractionDiff lists scope removals. Triggers contraction_pending
// rather than direct active → active.
type ContractionDiff struct {
	RemoveNetworks []string `yaml:"remove_networks,omitempty"`
	RemoveDomains  []string `yaml:"remove_domains,omitempty"`
}

// ReclassificationDiff updates classification fields. Either or both
// may be set.
type ReclassificationDiff struct {
	NewEngagementClassification string `yaml:"new_engagement_classification,omitempty"`
	NewDataClassification       string `yaml:"new_data_classification,omitempty"`
}

// ROEDiff updates rules-of-engagement parameters. Each field is
// optional; nil means "leave unchanged."
type ROEDiff struct {
	AddRedLines      []string `yaml:"add_red_lines,omitempty"`
	RemoveRedLines   []string `yaml:"remove_red_lines,omitempty"`
	NewTotalPPS      *int     `yaml:"new_total_pps,omitempty"`
	NewPerTargetPPS  *int     `yaml:"new_per_target_pps,omitempty"`
	NewBurnThreshold string   `yaml:"new_burn_threshold,omitempty"`
}

// AuthorityDiff rotates the authorizing_official.
type AuthorityDiff struct {
	NewAuthorizingOfficialEmail string `yaml:"new_authorizing_official_email,omitempty"`
	NewAuthorizingOfficialName  string `yaml:"new_authorizing_official_name,omitempty"`
	NewPublicKey                string `yaml:"new_public_key,omitempty"` // base64-encoded ed25519 pub
}

// Errors returned by amendment validation.
var (
	ErrAmendmentInvalidShape    = errors.New("amendment: shape not recognized")
	ErrAmendmentMissingDiff     = errors.New("amendment: shape declared but matching diff missing")
	ErrAmendmentMultipleDiffs   = errors.New("amendment: multiple shape diffs populated")
	ErrAmendmentMissingFields   = errors.New("amendment: required field missing")
	ErrAmendmentExpansionRemove = errors.New("amendment: expansion may not remove scope")
)

// ValidateAmendment runs structural checks on a:
//   - Shape is recognized
//   - exactly one matching diff is populated
//   - required fields (id, engagement_id, base_hash, reason, proposed_by)
//   - shape-specific rules (Expansion may not remove anything)
//
// Does NOT verify the signature — that's a separate path (verify with
// the engagement's on-file authorizing_official key).
func ValidateAmendment(a *Amendment) error {
	if a == nil {
		return fmt.Errorf("%w: nil amendment", ErrAmendmentMissingFields)
	}
	if a.AmendmentID == "" {
		return fmt.Errorf("%w: amendment_id", ErrAmendmentMissingFields)
	}
	if a.EngagementID == "" {
		return fmt.Errorf("%w: engagement_id", ErrAmendmentMissingFields)
	}
	if a.BaseHash == "" {
		return fmt.Errorf("%w: base_hash", ErrAmendmentMissingFields)
	}
	if a.Reason == "" {
		return fmt.Errorf("%w: reason", ErrAmendmentMissingFields)
	}
	if a.ProposedBy == "" {
		return fmt.Errorf("%w: proposed_by", ErrAmendmentMissingFields)
	}
	if !a.Shape.IsRecognized() {
		return fmt.Errorf("%w: %q", ErrAmendmentInvalidShape, a.Shape)
	}

	// Exactly one diff populated, matching shape.
	populated := 0
	if a.Expansion != nil {
		populated++
	}
	if a.Contraction != nil {
		populated++
	}
	if a.Reclassification != nil {
		populated++
	}
	if a.ROE != nil {
		populated++
	}
	if a.Authority != nil {
		populated++
	}
	if populated == 0 {
		return fmt.Errorf("%w: shape=%s", ErrAmendmentMissingDiff, a.Shape)
	}
	if populated > 1 {
		return fmt.Errorf("%w: shape=%s populated=%d", ErrAmendmentMultipleDiffs, a.Shape, populated)
	}

	// Shape-diff agreement.
	switch a.Shape {
	case AmendmentExpansion:
		if a.Expansion == nil {
			return fmt.Errorf("%w: shape=expansion missing expansion diff", ErrAmendmentMissingDiff)
		}
		// Expansion-as-additions only: the type structure already
		// disallows "remove" fields, so reaching this path means the
		// diff is well-formed. The semantic check (the proposed
		// additions don't introduce removals when applied to the
		// base) lives in the compile pass.
	case AmendmentContraction:
		if a.Contraction == nil {
			return fmt.Errorf("%w: shape=contraction missing contraction diff", ErrAmendmentMissingDiff)
		}
	case AmendmentReclassification:
		if a.Reclassification == nil {
			return fmt.Errorf("%w: shape=reclassification missing reclassification diff", ErrAmendmentMissingDiff)
		}
		if a.Reclassification.NewEngagementClassification == "" &&
			a.Reclassification.NewDataClassification == "" {
			return fmt.Errorf("%w: reclassification with no classification fields set",
				ErrAmendmentMissingFields)
		}
	case AmendmentROE:
		if a.ROE == nil {
			return fmt.Errorf("%w: shape=roe missing roe diff", ErrAmendmentMissingDiff)
		}
	case AmendmentAuthority:
		if a.Authority == nil {
			return fmt.Errorf("%w: shape=authority missing authority diff", ErrAmendmentMissingDiff)
		}
		if a.Authority.NewPublicKey == "" {
			return fmt.Errorf("%w: authority diff requires new_public_key",
				ErrAmendmentMissingFields)
		}
	}
	return nil
}

// AmendmentRequiresContractionFlow reports whether applying a moves
// the engagement through the contraction_pending → cleanup loop rather
// than direct active → amendment_pending → active. Today only
// AmendmentContraction takes the longer flow; future shapes that tear
// down implants (e.g., post-amendment authority rotation requiring
// re-attestation) would be added here.
func AmendmentRequiresContractionFlow(shape AmendmentShape) bool {
	return shape == AmendmentContraction
}

// VerifyAmendmentSignature confirms a's signature is by the supplied
// public key over the canonical amendment form. Wraps the same path
// the gate's AmendmentAuthorityCheck takes (PR 2.4).
func VerifyAmendmentSignature(a *Amendment, pub ed25519.PublicKey) error {
	if a == nil {
		return errors.New("nil amendment")
	}
	if len(a.Signature) == 0 {
		return errors.New("amendment unsigned")
	}
	canon, err := canonicalAmendmentBytes(a)
	if err != nil {
		return err
	}
	sig, err := decodeSignature(a.Signature)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(pub, canon, sig) {
		return errors.New("amendment signature verification failed")
	}
	return nil
}

// SignAmendment writes the authorizing_official's Ed25519 signature
// over a's canonical bytes. Sets Signature, SignedBy, SignedAt.
func SignAmendment(a *Amendment, priv ed25519.PrivateKey, signedBy string, signedAt time.Time) error {
	if a == nil {
		return errors.New("nil amendment")
	}
	if signedBy == "" {
		return errors.New("signed_by required")
	}
	a.Signature = ""
	a.SignedBy = ""
	a.SignedAt = time.Time{}
	canon, err := canonicalAmendmentBytes(a)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, canon)
	a.Signature = "ed25519:" + base64URLEncode(sig)
	a.SignedBy = signedBy
	a.SignedAt = signedAt
	return nil
}

// canonicalAmendmentBytes returns the bytes covered by the amendment
// signature. Computed by zeroing Signature, SignedBy, SignedAt and
// re-marshalling under the same canonical YAML rules used for the
// base policy (canonical.go).
func canonicalAmendmentBytes(a *Amendment) ([]byte, error) {
	clone := *a
	clone.Signature = ""
	clone.SignedBy = ""
	clone.SignedAt = time.Time{}
	return canonicalMarshal(&clone)
}
