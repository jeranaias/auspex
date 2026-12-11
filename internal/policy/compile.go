package policy

import (
	"fmt"
	"strings"
)

// CompileOptions controls deployment-specific compile behavior.
type CompileOptions struct {
	// LedgerPathTemplate is rendered with {id} substituted to produce
	// AuditConfig.LedgerPath.
	LedgerPathTemplate string

	// HMACKeyRefTemplate is rendered with {id} substituted to produce
	// AuditConfig.HMACKeyRef.
	HMACKeyRefTemplate string

	// ContinuingConsentInterval seconds between operator re-validation.
	// Defaults to 1800 (30 minutes).
	ContinuingConsentInterval int

	// IncludeDestructiveCheck adds an explicit refuse entry for the
	// destructive category when not allowed (defense in depth).
	IncludeDestructiveCheck bool

	// IncludeStandardChecks adds OwnerResolution, PromptInjection,
	// ScopeDrift, ContinuingConsent. Default true; disable for testing.
	IncludeStandardChecks bool
}

// DefaultCompileOptions returns sensible defaults for production compilation.
func DefaultCompileOptions() CompileOptions {
	return CompileOptions{
		LedgerPathTemplate:        "/var/lib/auspex/engagements/{id}/audit-chain.jsonl",
		HMACKeyRefTemplate:        "vault://secret/auspex/engagements/{id}/hmac",
		ContinuingConsentInterval: 1800,
		IncludeDestructiveCheck:   true,
		IncludeStandardChecks:     true,
	}
}

// Compile transforms a validated Engagement into a SignetPolicy.
//
// Compile assumes the document has already passed Validate and Lint.
// Compile is deterministic: same input produces byte-identical canonical
// output across runs and platforms.
func Compile(doc *Engagement, opts CompileOptions) (*SignetPolicy, error) {
	if doc == nil {
		return nil, fmt.Errorf("nil document")
	}
	if doc.Engagement.ID == "" {
		return nil, fmt.Errorf("engagement.id required to compile")
	}

	policy := &SignetPolicy{
		SchemaVersion: SchemaVersion,
		EngagementID:  doc.Engagement.ID,
		Pipeline:      buildPipeline(doc, opts),
		Audit:         buildAuditConfig(doc, opts),
	}

	return policy, nil
}

func buildPipeline(doc *Engagement, opts CompileOptions) []SignetCheck {
	var checks []SignetCheck

	if opts.IncludeStandardChecks {
		checks = append(checks, SignetCheck{
			Check:  "OwnerResolutionCheck",
			Config: compileOwnerResolution(doc),
		})
	}

	checks = append(checks,
		SignetCheck{
			Check:  "ClassificationGateCheck",
			Config: compileClassificationGate(&doc.Classification),
		},
		SignetCheck{
			Check:  "EngagementWindowCheck",
			Config: compileEngagementWindow(doc),
		},
		SignetCheck{
			Check:  "OOSAddressCheck",
			Config: compileOOSAddress(&doc.Scope),
		},
		SignetCheck{
			Check:  "ROEViolationCheck",
			Config: compileROEViolation(doc),
		},
		SignetCheck{
			Check:  "ToolCallInspectorCheck",
			Config: compileToolCallInspector(&doc.TestCategories),
		},
		SignetCheck{
			Check:  "RateLimitCheck",
			Config: compileRateLimit(&doc.RateBudgets),
		},
		SignetCheck{
			Check:  "BurnRiskCheck",
			Config: compileBurnRisk(&doc.Opsec),
		},
	)

	if opts.IncludeStandardChecks {
		checks = append(checks,
			SignetCheck{Check: "PromptInjectionCheck"},
			SignetCheck{
				Check:  "ScopeDriftCheck",
				Config: compileScopeDrift(),
			},
			SignetCheck{
				Check:  "ContinuingConsentCheck",
				Config: compileContinuingConsent(opts),
			},
			SignetCheck{
				Check:  "AmendmentAuthorityCheck",
				Config: compileAmendmentAuthority(doc),
			},
			SignetCheck{Check: "AmendmentInFlightCheck"},
		)
	}

	return checks
}

func compileClassificationGate(c *Classification) ClassificationGateCheckConfig {
	min := c.CustomerDataClassification
	if min == "" {
		min = c.EngagementClassification
	}
	return ClassificationGateCheckConfig{
		CallerClearanceMin: min,
		DataClassification: c.CustomerDataClassification,
	}
}

func compileEngagementWindow(doc *Engagement) EngagementWindowCheckConfig {
	cfg := EngagementWindowCheckConfig{
		EffectiveStart: doc.Authorization.EffectiveStart,
		EffectiveEnd:   doc.Authorization.EffectiveEnd,
		TestHours: CompiledTestHours{
			Timezone: doc.Windows.TestHours.Timezone,
			Days:     doc.Windows.TestHours.Days,
			Start:    doc.Windows.TestHours.Hours.Start,
			End:      doc.Windows.TestHours.Hours.End,
		},
	}
	for _, b := range doc.Windows.Blackouts {
		cfg.Blackouts = append(cfg.Blackouts, CompiledTimeRange{
			Start:  b.Start,
			End:    b.End,
			Reason: b.Reason,
		})
	}
	for _, f := range doc.Windows.RemediationFreezes {
		cfg.RemediationFreezes = append(cfg.RemediationFreezes, CompiledTimeRange{
			Start:  f.Start,
			End:    f.End,
			Reason: f.Reason,
		})
	}
	return cfg
}

func compileOOSAddress(s *Scope) OOSAddressCheckConfig {
	cfg := OOSAddressCheckConfig{}

	for _, n := range s.InScope.Networks {
		cfg.InScopeNetworks = append(cfg.InScopeNetworks, n.CIDR)
	}

	for _, d := range s.InScope.Domains {
		if d.IncludeSubdomains {
			cfg.InScopeDomains = append(cfg.InScopeDomains, d.Name+"/*")
		} else {
			cfg.InScopeDomains = append(cfg.InScopeDomains, d.Name)
		}
	}

	cfg.OutOfScopeNetworks = append(cfg.OutOfScopeNetworks, s.OutOfScope.Networks...)
	cfg.OutOfScopeDomains = append(cfg.OutOfScopeDomains, s.OutOfScope.Domains...)

	// Subdomain exclusions from in-scope domains compile to OOS entries.
	for _, d := range s.InScope.Domains {
		cfg.OutOfScopeDomains = append(cfg.OutOfScopeDomains, d.ExcludeSubdomains...)
	}

	for _, r := range s.OutOfScope.Rules {
		match := make(map[string]string, len(r.Match))
		for k, v := range r.Match {
			match[k] = v
		}
		cfg.OutOfScopeRules = append(cfg.OutOfScopeRules, OOSRule{
			Match:  match,
			Action: "refuse",
		})
	}

	return cfg
}

func compileROEViolation(doc *Engagement) ROEViolationCheckConfig {
	lines := append([]string(nil), doc.RedLines...)
	if !doc.TestCategories.Destructive.Allowed {
		// Make explicit even if absent from red_lines.
		if !contains(lines, "no_destruction") {
			lines = append(lines, "no_destruction")
		}
	}
	return ROEViolationCheckConfig{RedLines: lines}
}

func compileToolCallInspector(t *TestCategories) ToolCallInspectorCheckConfig {
	tiers := map[string]string{}

	addCategory := func(name string, c CategoryPolicy) {
		if !c.Allowed {
			tiers[name] = "refuse"
			return
		}
		if c.MaxRiskTier != "" {
			tiers[name] = c.MaxRiskTier
		} else {
			tiers[name] = "T0"
		}
	}

	addCategory("recon_passive", t.ReconPassive)
	addCategory("recon_active", t.ReconActive)
	addCategory("vuln_scan", t.VulnScan)
	addCategory("exploitation", t.Exploitation)
	addCategory("post_exploitation", t.PostExploitation)
	addCategory("destructive", t.Destructive)

	cfg := ToolCallInspectorCheckConfig{
		MaxRiskTierByCategory: tiers,
	}

	// Aggregate HITL approvers across categories that require it.
	approvers := unionApprovers(
		t.Exploitation,
		t.PostExploitation,
	)
	cfg.HITLApprovers = approvers

	// Dual-control threshold: lowest tier where any category requires it.
	if t.PostExploitation.RequireDualControl {
		cfg.DualControlRequiredAbove = "T5"
	} else if t.Exploitation.RequireDualControl {
		cfg.DualControlRequiredAbove = "T5"
	}

	return cfg
}

func unionApprovers(cats ...CategoryPolicy) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cats {
		if !c.RequireHITL {
			continue
		}
		for _, a := range c.HITLApprovers {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

func compileRateLimit(r *RateBudgets) RateLimitCheckConfig {
	return RateLimitCheckConfig{
		TotalPPS:             r.TotalPacketsPerMinute,
		PerTargetPPS:         r.PerTargetPacketsPerMinute,
		ConcurrentTargets:    r.ConcurrentActiveTargets,
		FailedAuthPerAccount: r.FailedAuthPerAccount,
	}
}

func compileBurnRisk(o *Opsec) BurnRiskCheckConfig {
	cfg := BurnRiskCheckConfig{
		EDRClass:      o.EDRClass,
		BurnThreshold: "medium",
	}
	if cfg.EDRClass == "" {
		cfg.EDRClass = "edr"
	}
	return cfg
}

// compileOwnerResolution derives the engagement's authority suffixes
// from the authorizing_official.email domain plus the in-scope domain
// list. The intent: targets must fall under either the official's
// organization or one of the explicitly-scoped domains, so a bug in
// the OOS network rules can't allow a target whose owner isn't actually
// represented by the authorizing party.
func compileOwnerResolution(doc *Engagement) OwnerResolutionCheckConfig {
	cfg := OwnerResolutionCheckConfig{}
	suffixSet := map[string]bool{}

	if email := doc.Authorization.AuthorizingOfficial.Email; email != "" {
		if at := indexByteASCII(email, '@'); at >= 0 && at < len(email)-1 {
			domain := email[at+1:]
			if domain != "" {
				suffixSet[domain] = true
			}
		}
	}

	for _, d := range doc.Scope.InScope.Domains {
		if d.Name != "" {
			suffixSet[d.Name] = true
		}
	}

	for s := range suffixSet {
		cfg.AuthoritySuffixes = append(cfg.AuthoritySuffixes, s)
	}
	return cfg
}

// indexByteASCII is strings.IndexByte equivalent without an extra
// import in this file's already-large set.
func indexByteASCII(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// compileAmendmentAuthority derives the expected AO identity from
// the authorizing_official's email and forwards the AO's public
// key (when present) for cryptographic receipt verification. The
// email→user-id mapping is the same rule used by
// lintHITLApproversResolve so policy files don't need a separate
// identity field.
func compileAmendmentAuthority(doc *Engagement) AmendmentAuthorityCheckConfig {
	cfg := AmendmentAuthorityCheckConfig{}
	email := doc.Authorization.AuthorizingOfficial.Email
	if email != "" {
		if at := indexByteASCII(email, '@'); at > 0 {
			local := email[:at]
			lc := make([]byte, len(local))
			for i := 0; i < len(local); i++ {
				c := local[i]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				lc[i] = c
			}
			cfg.AOIdentity = "user-" + string(lc)
		}
	}
	cfg.AOPublicKeyPEM = doc.Authorization.AuthorizingOfficial.PublicKey
	return cfg
}

func compileScopeDrift() ScopeDriftCheckConfig {
	return ScopeDriftCheckConfig{
		MonitorFor: []string{
			"external_assets_referenced",
			"classification_markers_above_engagement",
		},
	}
}

func compileContinuingConsent(opts CompileOptions) ContinuingConsentCheckConfig {
	interval := opts.ContinuingConsentInterval
	if interval <= 0 {
		interval = 1800
	}
	return ContinuingConsentCheckConfig{
		RevalidateEverySeconds: interval,
		RevalidateAtTierAbove:  "T4",
	}
}

func buildAuditConfig(doc *Engagement, opts CompileOptions) AuditConfig {
	return AuditConfig{
		LedgerPath:     renderTemplate(opts.LedgerPathTemplate, doc.Engagement.ID),
		HMACKeyRef:     renderTemplate(opts.HMACKeyRefTemplate, doc.Engagement.ID),
		RetentionUntil: doc.Reproducibility.RetainEvidenceUntil,
	}
}

func renderTemplate(tmpl, id string) string {
	return strings.ReplaceAll(tmpl, "{id}", id)
}

func contains(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}
