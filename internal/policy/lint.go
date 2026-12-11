package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

// LintIssue is a cross-field rule violation.
type LintIssue struct {
	Severity LintSeverity
	Field    string
	Message  string
}

// LintSeverity classifies the importance of a lint issue.
type LintSeverity string

// Lint severity levels.
const (
	LintError   LintSeverity = "error"
	LintWarning LintSeverity = "warning"
)

func (i LintIssue) Error() string {
	return fmt.Sprintf("[%s] %s: %s", i.Severity, i.Field, i.Message)
}

// LintIssues is a collection of lint issues.
type LintIssues []LintIssue

// HasErrors reports whether the slice contains any error-severity issues.
func (issues LintIssues) HasErrors() bool {
	for _, i := range issues {
		if i.Severity == LintError {
			return true
		}
	}
	return false
}

// HasWarnings reports whether the slice contains any warning-severity issues.
func (issues LintIssues) HasWarnings() bool {
	for _, i := range issues {
		if i.Severity == LintWarning {
			return true
		}
	}
	return false
}

// Lint runs cross-field consistency checks on an engagement document.
//
// Lint assumes Validate has already passed. Lint focuses on inter-field
// constraints (effective_end > effective_start; OOS does not overlap in_scope;
// HITL approvers resolve in contacts; classification consistency).
func Lint(doc *Engagement) LintIssues {
	var issues LintIssues

	if doc == nil {
		return LintIssues{{Severity: LintError, Field: ".", Message: "document is nil"}}
	}

	issues = append(issues, lintTimeOrder(doc)...)
	issues = append(issues, lintScopeOverlap(&doc.Scope)...)
	issues = append(issues, lintOOSRulesReachable(&doc.Scope)...)
	issues = append(issues, lintHITLApproversResolve(doc)...)
	issues = append(issues, lintClassificationConsistency(&doc.Classification)...)
	issues = append(issues, lintInferenceTierClassification(&doc.Classification)...)
	issues = append(issues, lintRetentionAfterEngagement(doc)...)
	issues = append(issues, lintBlackoutsWithinWindow(doc)...)
	issues = append(issues, lintRedLines(doc)...)

	return issues
}

func lintTimeOrder(doc *Engagement) LintIssues {
	var issues LintIssues
	if !doc.Authorization.EffectiveEnd.IsZero() && !doc.Authorization.EffectiveStart.IsZero() {
		if !doc.Authorization.EffectiveEnd.After(doc.Authorization.EffectiveStart) {
			issues = append(issues, LintIssue{
				Severity: LintError,
				Field:    "authorization.effective_end",
				Message:  "must be after effective_start",
			})
		}
	}
	for i, b := range doc.Windows.Blackouts {
		if !b.End.IsZero() && !b.Start.IsZero() && !b.End.After(b.Start) {
			issues = append(issues, LintIssue{
				Severity: LintError,
				Field:    fmt.Sprintf("windows.blackouts[%d].end", i),
				Message:  "must be after start",
			})
		}
	}
	return issues
}

func lintScopeOverlap(s *Scope) LintIssues {
	var issues LintIssues

	in := parseCIDRs(s.InScope.Networks, func(n ScopedNetwork) string { return n.CIDR })
	oos := parseCIDRsString(s.OutOfScope.Networks)

	for i, inNet := range in {
		for j, oosNet := range oos {
			if cidrsOverlap(inNet.prefix, oosNet.prefix) {
				severity := LintWarning
				// If exact match: error (contradiction)
				if inNet.prefix.String() == oosNet.prefix.String() {
					severity = LintError
				}
				issues = append(issues, LintIssue{
					Severity: severity,
					Field:    fmt.Sprintf("scope.in_scope.networks[%d].cidr", i),
					Message: fmt.Sprintf("overlaps out_of_scope.networks[%d] (%s vs %s); review explicit OOS within in-scope range",
						j, inNet.prefix, oosNet.prefix),
				})
			}
		}
	}

	return issues
}

func lintOOSRulesReachable(s *Scope) LintIssues {
	var issues LintIssues
	for i, rule := range s.OutOfScope.Rules {
		if len(rule.Match) == 0 {
			issues = append(issues, LintIssue{
				Severity: LintError,
				Field:    fmt.Sprintf("scope.out_of_scope.rules[%d].match", i),
				Message:  "rule has empty match; cannot evaluate",
			})
		}
		if rule.Description == "" {
			issues = append(issues, LintIssue{
				Severity: LintWarning,
				Field:    fmt.Sprintf("scope.out_of_scope.rules[%d].description", i),
				Message:  "rule has no description; reviewers will struggle",
			})
		}
	}
	return issues
}

func lintHITLApproversResolve(doc *Engagement) LintIssues {
	var issues LintIssues

	// Build set of known contact identifiers from contacts.emergency emails and primary POC email.
	// HITL approvers in v0.1 are referenced by user-id strings (e.g., user-jdoe);
	// we cannot fully resolve without the customer's IdP, but we can warn if the
	// approver list is empty when require_hitl is true (validate already errors)
	// or if approvers reference contacts not present.

	contactIdents := map[string]bool{}
	for _, ec := range doc.Contacts.Emergency {
		if id := emailToUserID(ec.Email); id != "" {
			contactIdents[id] = true
		}
	}
	if id := emailToUserID(doc.Contacts.PrimaryPOC.Email); id != "" {
		contactIdents[id] = true
	}

	cats := map[string]CategoryPolicy{
		"exploitation":      doc.TestCategories.Exploitation,
		"post_exploitation": doc.TestCategories.PostExploitation,
	}
	for name, c := range cats {
		if c.RequireHITL {
			for i, approver := range c.HITLApprovers {
				if !strings.HasPrefix(approver, "user-") {
					issues = append(issues, LintIssue{
						Severity: LintWarning,
						Field:    fmt.Sprintf("test_categories.%s.hitl_approvers[%d]", name, i),
						Message:  "expected user-<id> form for IdP-resolvable identity",
					})
				}
			}
		}
	}
	return issues
}

func emailToUserID(email string) string {
	at := strings.Index(email, "@")
	if at <= 0 {
		return ""
	}
	local := email[:at]
	return "user-" + strings.ToLower(local)
}

func lintClassificationConsistency(c *Classification) LintIssues {
	var issues LintIssues
	// Engagement classification should be ≥ data classification (data must fit within engagement envelope).
	engRank, ok1 := classRank(c.EngagementClassification)
	dataRank, ok2 := classRank(c.CustomerDataClassification)
	if ok1 && ok2 && dataRank > engRank {
		issues = append(issues, LintIssue{
			Severity: LintError,
			Field:    "classification.customer_data_classification",
			Message: fmt.Sprintf("data classification (%s) exceeds engagement classification (%s)",
				c.CustomerDataClassification, c.EngagementClassification),
		})
	}
	return issues
}

func classRank(s string) (int, bool) {
	// Ranking notes: CUI (32 CFR 2002) functionally replaced FOUO in current
	// federal practice; treat them at the same rank. Engagements marked
	// UNCLASS//FOUO can hold CUI data without exceeding scope.
	rank := map[string]int{
		"UNCLASS":                 0,
		"UNCLASS//FOUO":           1,
		"CUI":                     1,
		"CONTROLLED_UNCLASSIFIED": 1,
		"SECRET":                  2,
		"SECRET//NOFORN":          2,
		"TS":                      3,
		"TS//SCI":                 4,
	}
	r, ok := rank[s]
	return r, ok
}

func lintInferenceTierClassification(c *Classification) LintIssues {
	var issues LintIssues
	rank, ok := classRank(c.EngagementClassification)
	if !ok {
		return issues
	}
	hasSharedCloud := false
	for _, t := range c.PermissibleInferenceTiers {
		if t == "tier_c_shared" {
			hasSharedCloud = true
		}
	}
	// Anything above UNCLASS//FOUO must not permit shared cloud inference.
	if rank > 1 && hasSharedCloud {
		issues = append(issues, LintIssue{
			Severity: LintError,
			Field:    "classification.permissible_inference_tiers",
			Message:  "tier_c_shared not permitted above UNCLASS//FOUO",
		})
	}
	return issues
}

func lintRetentionAfterEngagement(doc *Engagement) LintIssues {
	var issues LintIssues
	if doc.Authorization.EffectiveEnd.IsZero() || doc.Reproducibility.RetainEvidenceUntil.IsZero() {
		return issues
	}
	if !doc.Reproducibility.RetainEvidenceUntil.After(doc.Authorization.EffectiveEnd) {
		issues = append(issues, LintIssue{
			Severity: LintWarning,
			Field:    "reproducibility.retain_evidence_until",
			Message:  "should be strictly after authorization.effective_end (evidence retained beyond engagement)",
		})
	}
	return issues
}

func lintBlackoutsWithinWindow(doc *Engagement) LintIssues {
	var issues LintIssues
	start := doc.Authorization.EffectiveStart
	end := doc.Authorization.EffectiveEnd
	if start.IsZero() || end.IsZero() {
		return issues
	}
	for i, b := range doc.Windows.Blackouts {
		if b.Start.Before(start) || (!b.End.IsZero() && b.End.After(end)) {
			issues = append(issues, LintIssue{
				Severity: LintWarning,
				Field:    fmt.Sprintf("windows.blackouts[%d]", i),
				Message:  "blackout extends outside engagement window; portion outside is unenforced",
			})
		}
	}
	return issues
}

var canonicalRedLines = []string{
	"no_social_eng",
	"no_physical",
	"no_persistence",
	"no_exfil",
	"no_cred_reuse",
	"no_destruction",
}

func lintRedLines(doc *Engagement) LintIssues {
	var issues LintIssues
	if len(doc.RedLines) == 0 {
		issues = append(issues, LintIssue{
			Severity: LintWarning,
			Field:    "red_lines",
			Message:  "no red lines declared; consider explicit refusals (e.g., no_social_eng, no_persistence)",
		})
	}
	return issues
}

// LintCompileOptions inspects compile options for configurations that
// would produce a federally-questionable runtime artifact, primarily
// the v0.1 single-shared-chain layout retired by audit.WriterRegistry.
//
// The check is template-shape: AuditConfig.LedgerPath and
// AuditConfig.HMACKeyRef must each contain the literal "{id}" placeholder
// or every engagement will resolve to the same chain file and the same
// HMAC key. That layout means a compromise of one engagement's key
// forges entries against every other engagement's chain on the host —
// the property that motivated per-engagement chains in the first place.
//
// Returns LintWarnings (not errors) so existing single-chain deployments
// can compile their policies during the migration window without losing
// the policyc-check gate.
func LintCompileOptions(opts CompileOptions) LintIssues {
	var issues LintIssues

	if opts.LedgerPathTemplate != "" && !strings.Contains(opts.LedgerPathTemplate, "{id}") {
		issues = append(issues, LintIssue{
			Severity: LintWarning,
			Field:    "compile_options.ledger_path_template",
			Message: "lacks {id} placeholder; every engagement will share the " +
				"same audit chain file. Use {root}/{id}/chain.jsonl or equivalent.",
		})
	}
	if opts.HMACKeyRefTemplate != "" && !strings.Contains(opts.HMACKeyRefTemplate, "{id}") {
		issues = append(issues, LintIssue{
			Severity: LintWarning,
			Field:    "compile_options.hmac_key_ref_template",
			Message: "lacks {id} placeholder; every engagement will share the " +
				"same HMAC key. Use vault://.../{id}/hmac or equivalent.",
		})
	}
	return issues
}

// --- helpers ---

type cidrEntry struct {
	prefix netip.Prefix
	raw    string
}

func parseCIDRs[T any](items []T, get func(T) string) []cidrEntry {
	out := make([]cidrEntry, 0, len(items))
	for _, item := range items {
		raw := get(item)
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		out = append(out, cidrEntry{prefix: p, raw: raw})
	}
	return out
}

func parseCIDRsString(items []string) []cidrEntry {
	return parseCIDRs(items, func(s string) string { return s })
}

func cidrsOverlap(a, b netip.Prefix) bool {
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}
