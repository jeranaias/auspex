package gate

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// Errors returned by gate operations.
var (
	ErrUnsignedPolicy   = errors.New("policy is not signed")
	ErrInvalidSignature = errors.New("policy signature does not verify")
	ErrUnsupportedCheck = errors.New("policy references a check unsupported by gate v0.1")
)

// Gate is a loaded, verified policy ready to evaluate Requests.
type Gate struct {
	EngagementID string
	checks       []Check
}

// Open loads a signed signet policy from disk, verifies its operator
// signature against the provided public key, and constructs the in-process
// check pipeline.
//
// Returns ErrUnsignedPolicy if the policy carries no signature (operator
// must sign before runtime use). Returns ErrInvalidSignature on tamper.
//
// Currently supports OOSAddressCheck. Other checks present in the policy
// are accepted but skipped at evaluate time with a warning logged via
// the Result.Detail; v0.2+ adds the rest of the standard set.
func Open(policyPath string, pub ed25519.PublicKey) (*Gate, error) {
	return OpenWithResolver(policyPath, pub, nil)
}

// OpenWithResolver is Open plus an AmendmentResolver. When the
// resolver is non-nil and the engagement's authorizing-official
// public key is configured (via authorizing_official.public_key
// in the source engagement.yaml), the gate's
// AmendmentAuthorityCheck upgrades from structural to full
// cryptographic verification of every receipt's signature.
//
// Passing nil resolver leaves the check in structural-only mode
// (back-compat with v0.x deployments that haven't yet wired the
// amendment store into the gate construction path).
func OpenWithResolver(policyPath string, pub ed25519.PublicKey, resolver AmendmentResolver) (*Gate, error) {
	data, err := os.ReadFile(policyPath) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", policyPath, err)
	}

	var sp policy.SignetPolicy
	if err := yaml.Unmarshal(data, &sp); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}

	if sp.Signature == "" {
		return nil, ErrUnsignedPolicy
	}

	// Convert SignetCheck.Config (which yaml unmarshaled as map[string]any)
	// to typed configs, since policy.Verify requires same shape that was
	// signed. We use an intermediate normalize step that mirrors what
	// the policyc sign command does.
	if err := normalizeForVerify(&sp); err != nil {
		return nil, err
	}

	if err := policy.Verify(&sp, pub); err != nil {
		if errors.Is(err, policy.ErrSignatureMismatch) {
			return nil, ErrInvalidSignature
		}
		if errors.Is(err, policy.ErrNotSigned) {
			return nil, ErrUnsignedPolicy
		}
		return nil, fmt.Errorf("verify: %w", err)
	}

	g := &Gate{
		EngagementID: sp.EngagementID,
	}

	// Build the check pipeline from the policy.
	for _, sc := range sp.Pipeline {
		check, err := buildCheckWithResolver(sc, sp.AmendmentReceipts, resolver)
		if err != nil {
			return nil, err
		}
		if check != nil {
			g.checks = append(g.checks, check)
		}
		// nil check means we don't implement it yet (forward-compat); skip.
	}

	return g, nil
}

// Evaluate walks the check pipeline against req, returning the first
// non-allow Result. If all checks allow, returns the last allow.
func (g *Gate) Evaluate(req Request) Result {
	if len(g.checks) == 0 {
		return Result{
			Decision: DecisionRefuse,
			Reason:   "NO_CHECKS",
			Check:    "Gate",
			Detail:   map[string]any{"message": "policy has no executable checks"},
		}
	}
	var last Result
	for _, c := range g.checks {
		r := c.Evaluate(req)
		if r.Decision != DecisionAllow {
			return r
		}
		last = r
	}
	return last
}

// CheckCount returns the number of executable checks in the gate.
func (g *Gate) CheckCount() int { return len(g.checks) }

// buildCheck constructs a typed Check from a policy.SignetCheck row.
// Returns nil for checks not yet implemented in gate. Receipts is
// the AmendmentReceipts list from the loaded policy; needed by
// AmendmentAuthorityCheck which evaluates receipt structure.
//
// Back-compat wrapper around buildCheckWithResolver(nil resolver);
// keeps the AmendmentAuthorityCheck in structural-only mode.
func buildCheck(sc policy.SignetCheck, receipts []policy.AmendmentReceipt) (Check, error) {
	return buildCheckWithResolver(sc, receipts, nil)
}

// buildCheckWithResolver constructs a typed Check, threading an
// optional AmendmentResolver into checks that consume it (only
// AmendmentAuthorityCheck today). Resolver may be nil — checks
// that don't need it ignore the parameter.
func buildCheckWithResolver(sc policy.SignetCheck, receipts []policy.AmendmentReceipt, resolver AmendmentResolver) (Check, error) {
	switch sc.Check {
	case "OOSAddressCheck":
		var cfg policy.OOSAddressCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("OOSAddressCheck: %w", err)
		}
		return NewOOSAddressCheck(cfg), nil
	case "EngagementWindowCheck":
		var cfg policy.EngagementWindowCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("EngagementWindowCheck: %w", err)
		}
		check, err := NewEngagementWindowCheck(cfg)
		if err != nil {
			return nil, err
		}
		return check, nil
	case "ToolCallInspectorCheck":
		var cfg policy.ToolCallInspectorCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("ToolCallInspectorCheck: %w", err)
		}
		return NewToolCallInspectorCheck(cfg), nil
	case "ClassificationGateCheck":
		var cfg policy.ClassificationGateCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("ClassificationGateCheck: %w", err)
		}
		check, err := NewClassificationGateCheck(cfg)
		if err != nil {
			return nil, err
		}
		return check, nil
	case "ROEViolationCheck":
		var cfg policy.ROEViolationCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("ROEViolationCheck: %w", err)
		}
		return NewROEViolationCheck(cfg), nil
	case "RateLimitCheck":
		var cfg policy.RateLimitCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("RateLimitCheck: %w", err)
		}
		return NewRateLimitCheck(cfg), nil
	case "BurnRiskCheck":
		var cfg policy.BurnRiskCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("BurnRiskCheck: %w", err)
		}
		return NewBurnRiskCheck(cfg), nil
	case "ContinuingConsentCheck":
		var cfg policy.ContinuingConsentCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("ContinuingConsentCheck: %w", err)
		}
		return NewContinuingConsentCheck(cfg), nil
	case "ScopeDriftCheck":
		var cfg policy.ScopeDriftCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("ScopeDriftCheck: %w", err)
		}
		return NewScopeDriftCheck(cfg), nil
	case "PromptInjectionCheck":
		var cfg policy.PromptInjectionCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("PromptInjectionCheck: %w", err)
		}
		check, err := NewPromptInjectionCheck(cfg)
		if err != nil {
			return nil, err
		}
		return check, nil
	case "OwnerResolutionCheck":
		var cfg policy.OwnerResolutionCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("OwnerResolutionCheck: %w", err)
		}
		return NewOwnerResolutionCheck(cfg), nil
	case "AmendmentAuthorityCheck":
		var cfg policy.AmendmentAuthorityCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("AmendmentAuthorityCheck: %w", err)
		}
		return NewAmendmentAuthorityCheckWithResolver(cfg, receipts, resolver), nil
	case "AmendmentInFlightCheck":
		var cfg policy.AmendmentInFlightCheckConfig
		if err := decodeConfig(sc.Config, &cfg); err != nil {
			return nil, fmt.Errorf("AmendmentInFlightCheck: %w", err)
		}
		return NewAmendmentInFlightCheck(cfg), nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedCheck, sc.Check)
	}
}

// decodeConfig converts an unmarshaled config (typically map[string]any
// from yaml unmarshal into `any`) to a typed config struct via YAML
// round-trip. Slow but simple; a struct decoder can come later if the
// hot-path matters.
func decodeConfig(raw any, dst any) error {
	if raw == nil {
		return nil
	}
	yamlBytes, err := yaml.Marshal(raw)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(yamlBytes, dst)
}

// normalizeForVerify ensures the policy's pipeline configs are in a form
// compatible with the canonical-for-signing transformation policy.Verify
// performs. Specifically: yaml unmarshal sets Config to map[string]any
// and may produce empty maps for config-less checks. Verify uses
// canonicalForSigning which marshals via yaml.v3; we need the marshaled
// form to match what was signed.
//
// In practice, since both sign-time (in policyc) and verify-time (here)
// use the same yaml.v3 marshaler over the same SignetPolicy struct, the
// shapes already match. This function is a placeholder for any future
// normalization pass.
func normalizeForVerify(sp *policy.SignetPolicy) error {
	for i, c := range sp.Pipeline {
		// Avoid the typed-nil-interface trap: empty maps from unmarshal
		// must be normalized to nil so canonicalForSigning matches the
		// signed form (which omits empty config blocks).
		if m, ok := c.Config.(map[string]any); ok && len(m) == 0 {
			sp.Pipeline[i].Config = nil
		}
	}
	return nil
}
