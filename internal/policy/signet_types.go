// Package policy contains auspex's Go-side interop types for the
// signet engagement-policy schema.
//
// The canonical implementation of signet is the Apache 2.0 Python
// package signet-sign:
//
//	source: https://github.com/jeranaias/signet
//	PyPI:   https://pypi.org/project/signet-sign/
//	docs:   https://jeranaias.github.io/signet/
//
// signet is a separate project with its own runtime, release
// cadence, and contributor base. auspex is the first first-class
// consumer of signet's full pipeline; see
// docs/04-SIGNET-INTEGRATION.md for the integration contract.
//
// Because signet is Python and auspex is Go, this package
// re-declares signet's wire-format types in Go so the auspex
// runtime can produce, sign, verify, and consume
// signet-compatible engagement.signet.yaml artifacts without
// invoking the Python runtime. Types here MUST track signet's
// upstream schema. When signet's schema changes, sync this file
// before depending on the new behavior.
//
// Custom checks auspex contributes (OOSAddressCheck,
// EngagementWindowCheck, ROEViolationCheck,
// AmendmentAuthorityCheck, AmendmentInFlightCheck, hardenings of
// ToolCallInspectorCheck / ScopeDriftCheck) ship upstream as the
// signet.plugins.auspex package.
package policy

import "time"

// SignetPolicy is the compiled, signet-native form of an engagement policy.
//
// Produced by Compile from a validated Engagement document. Loaded by the
// signet runtime as the engagement's authoritative scope.
//
// See docs/02-SCOPE-AS-CODE.md "The compiled artifact" section for the
// canonical schema.
type SignetPolicy struct {
	SchemaVersion     int                `yaml:"schema_version"`
	EngagementID      string             `yaml:"engagement_id"`
	Signature         string             `yaml:"signature,omitempty"` // ed25519 over canonical form (signing fields excluded)
	SignedBy          string             `yaml:"signed_by,omitempty"`
	SignedAt          time.Time          `yaml:"signed_at,omitempty"`
	Pipeline          []SignetCheck      `yaml:"pipeline"`
	Audit             AuditConfig        `yaml:"audit"`
	AmendmentReceipts []AmendmentReceipt `yaml:"amendment_receipts,omitempty"`
}

// SignetCheck is one entry in the policy pipeline.
//
// Config holds the per-check configuration. Each check's config has its own
// Go type (e.g., OOSAddressCheckConfig); yaml.v3 marshals concrete types
// transparently so the emitted YAML matches the doc's per-check shape.
type SignetCheck struct {
	Check  string `yaml:"check"`
	Config any    `yaml:"config,omitempty"`
}

// AuditConfig declares engagement-side audit chain configuration.
type AuditConfig struct {
	LedgerPath     string    `yaml:"ledger_path"`
	HMACKeyRef     string    `yaml:"hmac_key_ref"`
	RetentionUntil time.Time `yaml:"retention_until"`
}

// --- Per-check config types ---

// OOSAddressCheckConfig configures scope enforcement against IPs, CIDRs, and domains.
type OOSAddressCheckConfig struct {
	InScopeNetworks    []string  `yaml:"in_scope_networks,omitempty"`
	InScopeDomains     []string  `yaml:"in_scope_domains,omitempty"`
	OutOfScopeNetworks []string  `yaml:"out_of_scope_networks,omitempty"`
	OutOfScopeDomains  []string  `yaml:"out_of_scope_domains,omitempty"`
	OutOfScopeRules    []OOSRule `yaml:"out_of_scope_rules,omitempty"`
}

// OOSRule is a tagged refusal rule in the compiled artifact.
type OOSRule struct {
	Match  map[string]string `yaml:",inline"`
	Action string            `yaml:"action"`
}

// ClassificationGateCheckConfig declares the engagement's classification posture.
type ClassificationGateCheckConfig struct {
	CallerClearanceMin string `yaml:"caller_clearance_min"`
	DataClassification string `yaml:"data_classification"`
}

// EngagementWindowCheckConfig declares temporal scope.
type EngagementWindowCheckConfig struct {
	EffectiveStart     time.Time           `yaml:"effective_start"`
	EffectiveEnd       time.Time           `yaml:"effective_end"`
	TestHours          CompiledTestHours   `yaml:"test_hours"`
	Blackouts          []CompiledTimeRange `yaml:"blackouts,omitempty"`
	RemediationFreezes []CompiledTimeRange `yaml:"remediation_freezes,omitempty"`
}

// CompiledTestHours mirrors the source TestHours with normalized field shapes.
type CompiledTestHours struct {
	Timezone string   `yaml:"timezone"`
	Days     []string `yaml:"days"`
	Start    string   `yaml:"start"`
	End      string   `yaml:"end"`
}

// CompiledTimeRange is a normalized time range for compiled output.
type CompiledTimeRange struct {
	Start  time.Time `yaml:"start"`
	End    time.Time `yaml:"end,omitempty"`
	Reason string    `yaml:"reason,omitempty"`
}

// ROEViolationCheckConfig holds the engagement's red lines.
type ROEViolationCheckConfig struct {
	RedLines []string `yaml:"red_lines"`
}

// ToolCallInspectorCheckConfig configures tool-call risk-tier gating.
type ToolCallInspectorCheckConfig struct {
	MaxRiskTierByCategory    map[string]string `yaml:"max_risk_tier_by_category"`
	HITLApprovers            []string          `yaml:"hitl_approvers,omitempty"`
	DualControlRequiredAbove string            `yaml:"dual_control_required_above,omitempty"`
}

// RateLimitCheckConfig configures engagement-wide rate budgets.
type RateLimitCheckConfig struct {
	TotalPPS             int `yaml:"total_pps"`
	PerTargetPPS         int `yaml:"per_target_pps"`
	ConcurrentTargets    int `yaml:"concurrent_targets"`
	FailedAuthPerAccount int `yaml:"failed_auth_per_account,omitempty"`
}

// BurnRiskCheckConfig configures detectability evaluation.
type BurnRiskCheckConfig struct {
	EDRClass      string `yaml:"edr_class"`
	BurnThreshold string `yaml:"burn_threshold"`
}

// ScopeDriftCheckConfig configures drift detection patterns.
type ScopeDriftCheckConfig struct {
	MonitorFor []string `yaml:"monitor_for"`
}

// ContinuingConsentCheckConfig configures periodic re-validation.
type ContinuingConsentCheckConfig struct {
	RevalidateEverySeconds int    `yaml:"revalidate_every_seconds"`
	RevalidateAtTierAbove  string `yaml:"revalidate_at_tier_above,omitempty"`
}

// OwnerResolutionCheckConfig configures the authorizing-authority
// owner check.
//
// AuthoritySuffixes is a list of domain suffixes that fall under the
// engagement's authorizing official's authority (typically derived
// from the authorizing_official.email domain at compile time, plus
// any explicit additions). A domain target must end with one of these
// suffixes to pass; IP targets pass without resolution.
//
// Empty AuthoritySuffixes treats the check as informational (allow
// with NO_AUTHORITY_CONFIGURED reason) so policies that don't yet
// declare authorities aren't blocked at gate-load time.
type OwnerResolutionCheckConfig struct {
	AuthoritySuffixes []string `yaml:"authority_suffixes,omitempty"`
}

// AmendmentInFlightCheckConfig configures the in-flight refusal
// behaviour. v0.x has no tunables; the type exists so the pipeline
// shape is uniform across checks (every check has its own typed
// config). Future: per-shape override (e.g., contraction may want
// stricter behaviour than expansion).
type AmendmentInFlightCheckConfig struct{}

// AmendmentAuthorityCheckConfig configures the gate-side
// amendment-authority verification.
//
// Two modes, controlled by which fields are populated:
//
//   - Structural (v0.x default; backwards-compatible): only
//     AOIdentity is set. Each receipt must (a) have a non-empty
//     Signature, (b) have SignedBy == AOIdentity. Catches a
//     forged identity but cannot detect a forged signature
//     value because the canonical amendment bytes are not
//     reconstructable from the receipt alone.
//
//   - Cryptographic (PR 6.5+): AOPublicKeyPEM is also
//     populated, and the gate is constructed with an
//     AmendmentResolver that returns the canonical YAML bytes
//     of each amendment by ID. Each receipt's Signature is
//     re-verified against the AO's public key over those
//     bytes; a forged Signature is detected.
//
// AOIdentity is the expected SignedBy identifier (typically
// `user-<lowercase-local-part-of-email>`). When an Authority-
// shape amendment rotates the AO, subsequent amendments must
// show the new identity; the rotation is recorded on the
// engagement record and the gate is reloaded.
type AmendmentAuthorityCheckConfig struct {
	AOIdentity string `yaml:"ao_identity,omitempty"`

	// AOPublicKeyPEM is the authorizing official's Ed25519
	// public key in PKIX PEM form. Empty leaves the check in
	// structural-only mode.
	AOPublicKeyPEM string `yaml:"ao_public_key_pem,omitempty"`
}

// PromptInjectionCheckConfig configures prompt-injection detection.
//
// The check ships with a curated default pattern set covering the
// best-known injection shapes (instruction-override, role-marker
// leakage, mode-override). Operators can extend with engagement-
// specific patterns via CustomPatterns; the patterns are compiled as
// case-insensitive regular expressions.
type PromptInjectionCheckConfig struct {
	// CustomPatterns is an optional list of regex patterns to detect
	// in addition to the curated defaults. Each pattern is applied
	// case-insensitively against the request's free-form text fields.
	CustomPatterns []string `yaml:"custom_patterns,omitempty"`

	// DisableDefaults skips the curated pattern set when true. Useful
	// for engagements that need exact-pattern control without bundled
	// defaults; almost never the right choice for federal customers.
	DisableDefaults bool `yaml:"disable_defaults,omitempty"`
}
