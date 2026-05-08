package policy

import (
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ValidationError is a single schema violation tagged with the field path.
type ValidationError struct {
	Field   string
	Message string
}

func (e ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

// ValidationErrors is a collection of validation errors.
type ValidationErrors []ValidationError

func (errs ValidationErrors) Error() string {
	if len(errs) == 0 {
		return "no validation errors"
	}
	if len(errs) == 1 {
		return errs[0].Error()
	}
	parts := make([]string, len(errs))
	for i, e := range errs {
		parts[i] = e.Error()
	}
	return fmt.Sprintf("%d validation errors:\n  - %s", len(errs), strings.Join(parts, "\n  - "))
}

// HasErrors reports whether the slice contains any errors.
func (errs ValidationErrors) HasErrors() bool { return len(errs) > 0 }

// Validate runs schema validation against an engagement policy document.
//
// Validation enforces required fields, type constraints, and enum membership.
// Cross-field rules belong in Lint, not Validate.
func Validate(doc *Engagement) ValidationErrors {
	var errs ValidationErrors

	if doc == nil {
		return ValidationErrors{{Field: ".", Message: "document is nil"}}
	}

	if doc.SchemaVersion != SchemaVersion {
		errs = append(errs, ValidationError{
			Field:   "schema_version",
			Message: fmt.Sprintf("expected %d, got %d", SchemaVersion, doc.SchemaVersion),
		})
	}

	errs = append(errs, validateEngagementMeta(&doc.Engagement)...)
	errs = append(errs, validateAuthorization(&doc.Authorization)...)
	errs = append(errs, validateScope(&doc.Scope)...)
	errs = append(errs, validateTestCategories(&doc.TestCategories)...)
	errs = append(errs, validateWindows(&doc.Windows)...)
	errs = append(errs, validateClassification(&doc.Classification)...)
	errs = append(errs, validateRateBudgets(&doc.RateBudgets)...)
	errs = append(errs, validateContacts(&doc.Contacts)...)
	errs = append(errs, validateReporting(&doc.Reporting)...)
	errs = append(errs, validateReproducibility(&doc.Reproducibility)...)

	return errs
}

var engagementIDPattern = regexp.MustCompile(`^eng-\d{4}-\d{4}-[a-z0-9-]+$`)

func validateEngagementMeta(m *EngagementMeta) ValidationErrors {
	var errs ValidationErrors
	if m.ID == "" {
		errs = append(errs, ValidationError{Field: "engagement.id", Message: "required"})
	} else if !engagementIDPattern.MatchString(m.ID) {
		errs = append(errs, ValidationError{
			Field:   "engagement.id",
			Message: "must match eng-YYYY-NNNN-<slug> (e.g., eng-2026-0517-acme)",
		})
	}
	if m.Name == "" {
		errs = append(errs, ValidationError{Field: "engagement.name", Message: "required"})
	}
	if m.Customer == "" {
		errs = append(errs, ValidationError{Field: "engagement.customer", Message: "required"})
	}
	if m.EngagementClass == "" {
		errs = append(errs, ValidationError{Field: "engagement.engagement_class", Message: "required"})
	} else if !isValidEngagementClass(m.EngagementClass) {
		errs = append(errs, ValidationError{
			Field:   "engagement.engagement_class",
			Message: fmt.Sprintf("must be one of: %s", joinClasses(ValidEngagementClasses())),
		})
	}
	return errs
}

func isValidEngagementClass(c EngagementClass) bool {
	for _, v := range ValidEngagementClasses() {
		if c == v {
			return true
		}
	}
	return false
}

func joinClasses(cs []EngagementClass) string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = string(c)
	}
	return strings.Join(out, ", ")
}

var sha256HashPattern = regexp.MustCompile(`^sha256:[0-9a-fA-F]{6,64}\.{0,3}$`)

func validateAuthorization(a *Authorization) ValidationErrors {
	var errs ValidationErrors
	if a.SOWDocument == "" {
		errs = append(errs, ValidationError{Field: "authorization.sow_document", Message: "required"})
	}
	if a.SOWHash == "" {
		errs = append(errs, ValidationError{Field: "authorization.sow_hash", Message: "required"})
	} else if !sha256HashPattern.MatchString(a.SOWHash) {
		errs = append(errs, ValidationError{
			Field:   "authorization.sow_hash",
			Message: "must be sha256:<hex> form",
		})
	}
	if a.AuthLetter == "" {
		errs = append(errs, ValidationError{Field: "authorization.auth_letter", Message: "required"})
	}
	if a.AuthLetterHash == "" {
		errs = append(errs, ValidationError{Field: "authorization.auth_letter_hash", Message: "required"})
	} else if !sha256HashPattern.MatchString(a.AuthLetterHash) {
		errs = append(errs, ValidationError{
			Field:   "authorization.auth_letter_hash",
			Message: "must be sha256:<hex> form",
		})
	}
	errs = append(errs, validateAuthorizingOfficial(&a.AuthorizingOfficial)...)
	if a.EffectiveStart.IsZero() {
		errs = append(errs, ValidationError{Field: "authorization.effective_start", Message: "required"})
	}
	if a.EffectiveEnd.IsZero() {
		errs = append(errs, ValidationError{Field: "authorization.effective_end", Message: "required"})
	}
	return errs
}

func validateAuthorizingOfficial(ao *AuthorizingOfficial) ValidationErrors {
	var errs ValidationErrors
	prefix := "authorization.authorizing_official"
	if ao.Name == "" {
		errs = append(errs, ValidationError{Field: prefix + ".name", Message: "required"})
	}
	if ao.Title == "" {
		errs = append(errs, ValidationError{Field: prefix + ".title", Message: "required"})
	}
	if ao.Email == "" {
		errs = append(errs, ValidationError{Field: prefix + ".email", Message: "required"})
	} else if _, err := mail.ParseAddress(ao.Email); err != nil {
		errs = append(errs, ValidationError{Field: prefix + ".email", Message: "must be RFC 5322 address"})
	}
	return errs
}

func validateScope(s *Scope) ValidationErrors {
	var errs ValidationErrors
	hasAnyInScope := len(s.InScope.Networks) > 0 || len(s.InScope.Domains) > 0 ||
		len(s.InScope.CloudAssets) > 0 || len(s.InScope.WebApps) > 0
	if !hasAnyInScope {
		errs = append(errs, ValidationError{
			Field:   "scope.in_scope",
			Message: "at least one of networks/domains/cloud_assets/web_apps required",
		})
	}
	for i, n := range s.InScope.Networks {
		if _, err := netip.ParsePrefix(n.CIDR); err != nil {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("scope.in_scope.networks[%d].cidr", i),
				Message: "must be a valid CIDR",
			})
		}
	}
	for i, d := range s.InScope.Domains {
		if d.Name == "" {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("scope.in_scope.domains[%d].name", i),
				Message: "required",
			})
		}
	}
	for i, w := range s.InScope.WebApps {
		if w.URL == "" {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("scope.in_scope.web_apps[%d].url", i),
				Message: "required",
			})
		} else if _, err := url.ParseRequestURI(w.URL); err != nil {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("scope.in_scope.web_apps[%d].url", i),
				Message: "must be a valid URL",
			})
		}
		switch w.Scope {
		case "full", "read_only", "":
		default:
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("scope.in_scope.web_apps[%d].scope", i),
				Message: "must be 'full' or 'read_only'",
			})
		}
	}
	for i, n := range s.OutOfScope.Networks {
		if _, err := netip.ParsePrefix(n); err != nil {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("scope.out_of_scope.networks[%d]", i),
				Message: "must be a valid CIDR",
			})
		}
	}
	return errs
}

var validRiskTiers = map[string]bool{
	"T0": true, "T1": true, "T2": true, "T3": true,
	"T4": true, "T5": true, "T6": true, "T7": true,
}

func validateTestCategories(t *TestCategories) ValidationErrors {
	var errs ValidationErrors
	cats := map[string]*CategoryPolicy{
		"recon_passive":     &t.ReconPassive,
		"recon_active":      &t.ReconActive,
		"vuln_scan":         &t.VulnScan,
		"exploitation":      &t.Exploitation,
		"post_exploitation": &t.PostExploitation,
		"destructive":       &t.Destructive,
	}
	for name, c := range cats {
		errs = append(errs, validateCategory("test_categories."+name, c)...)
	}
	return errs
}

func validateCategory(field string, c *CategoryPolicy) ValidationErrors {
	var errs ValidationErrors
	if c.Allowed && c.MaxRiskTier != "" && !validRiskTiers[c.MaxRiskTier] {
		errs = append(errs, ValidationError{
			Field:   field + ".max_risk_tier",
			Message: "must be T0..T7",
		})
	}
	if c.RequireHITL && len(c.HITLApprovers) == 0 {
		errs = append(errs, ValidationError{
			Field:   field + ".hitl_approvers",
			Message: "require_hitl=true requires at least one approver",
		})
	}
	return errs
}

var validDays = map[string]bool{
	"Mon": true, "Tue": true, "Wed": true, "Thu": true, "Fri": true, "Sat": true, "Sun": true,
}

var hhmmPattern = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

func validateWindows(w *Windows) ValidationErrors {
	var errs ValidationErrors
	if w.TestHours.Timezone == "" {
		errs = append(errs, ValidationError{Field: "windows.test_hours.timezone", Message: "required"})
	} else if _, err := time.LoadLocation(w.TestHours.Timezone); err != nil {
		errs = append(errs, ValidationError{
			Field:   "windows.test_hours.timezone",
			Message: "must be valid IANA timezone",
		})
	}
	if len(w.TestHours.Days) == 0 {
		errs = append(errs, ValidationError{Field: "windows.test_hours.days", Message: "required"})
	} else {
		for _, d := range w.TestHours.Days {
			if !validDays[d] {
				errs = append(errs, ValidationError{
					Field:   "windows.test_hours.days",
					Message: fmt.Sprintf("invalid day %q (use Mon..Sun)", d),
				})
			}
		}
	}
	if w.TestHours.Hours.Start == "" {
		errs = append(errs, ValidationError{Field: "windows.test_hours.hours.start", Message: "required"})
	} else if !hhmmPattern.MatchString(w.TestHours.Hours.Start) {
		errs = append(errs, ValidationError{Field: "windows.test_hours.hours.start", Message: "must be HH:MM"})
	}
	if w.TestHours.Hours.End == "" {
		errs = append(errs, ValidationError{Field: "windows.test_hours.hours.end", Message: "required"})
	} else if !hhmmPattern.MatchString(w.TestHours.Hours.End) {
		errs = append(errs, ValidationError{Field: "windows.test_hours.hours.end", Message: "must be HH:MM"})
	}
	for i, b := range w.Blackouts {
		if b.Start.IsZero() {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("windows.blackouts[%d].start", i),
				Message: "required",
			})
		}
	}
	return errs
}

var validClassifications = map[string]bool{
	"UNCLASS":                   true,
	"UNCLASS//FOUO":             true,
	"CONTROLLED_UNCLASSIFIED":   true,
	"CUI":                       true,
	"SECRET":                    true,
	"SECRET//NOFORN":            true,
	"TS":                        true,
	"TS//SCI":                   true,
}

var validInferenceTiers = map[string]bool{
	"tier_a_local":     true,
	"tier_b_dedicated": true,
	"tier_c_shared":    true,
}

func validateClassification(c *Classification) ValidationErrors {
	var errs ValidationErrors
	if c.EngagementClassification == "" {
		errs = append(errs, ValidationError{
			Field:   "classification.engagement_classification",
			Message: "required",
		})
	} else if !validClassifications[c.EngagementClassification] {
		errs = append(errs, ValidationError{
			Field:   "classification.engagement_classification",
			Message: "unknown classification marker",
		})
	}
	if len(c.PermissibleInferenceTiers) == 0 {
		errs = append(errs, ValidationError{
			Field:   "classification.permissible_inference_tiers",
			Message: "at least one required",
		})
	}
	for i, t := range c.PermissibleInferenceTiers {
		if !validInferenceTiers[t] {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("classification.permissible_inference_tiers[%d]", i),
				Message: "must be tier_a_local | tier_b_dedicated | tier_c_shared",
			})
		}
	}
	return errs
}

func validateRateBudgets(r *RateBudgets) ValidationErrors {
	var errs ValidationErrors
	if r.TotalPacketsPerMinute < 0 {
		errs = append(errs, ValidationError{
			Field:   "rate_budgets.total_packets_per_minute",
			Message: "must be ≥ 0",
		})
	}
	if r.PerTargetPacketsPerMinute < 0 {
		errs = append(errs, ValidationError{
			Field:   "rate_budgets.per_target_packets_per_minute",
			Message: "must be ≥ 0",
		})
	}
	if r.ConcurrentActiveTargets < 0 {
		errs = append(errs, ValidationError{
			Field:   "rate_budgets.concurrent_active_targets",
			Message: "must be ≥ 0",
		})
	}
	return errs
}

func validateContacts(c *Contacts) ValidationErrors {
	var errs ValidationErrors
	if len(c.Emergency) == 0 {
		errs = append(errs, ValidationError{
			Field:   "contacts.emergency",
			Message: "at least one emergency contact required",
		})
	}
	for i, ec := range c.Emergency {
		prefix := fmt.Sprintf("contacts.emergency[%d]", i)
		if ec.Name == "" {
			errs = append(errs, ValidationError{Field: prefix + ".name", Message: "required"})
		}
		if ec.Email == "" {
			errs = append(errs, ValidationError{Field: prefix + ".email", Message: "required"})
		} else if _, err := mail.ParseAddress(ec.Email); err != nil {
			errs = append(errs, ValidationError{Field: prefix + ".email", Message: "must be RFC 5322 address"})
		}
	}
	if c.PrimaryPOC.Name == "" {
		errs = append(errs, ValidationError{Field: "contacts.primary_poc.name", Message: "required"})
	}
	if c.PrimaryPOC.Email == "" {
		errs = append(errs, ValidationError{Field: "contacts.primary_poc.email", Message: "required"})
	} else if _, err := mail.ParseAddress(c.PrimaryPOC.Email); err != nil {
		errs = append(errs, ValidationError{Field: "contacts.primary_poc.email", Message: "must be RFC 5322 address"})
	}
	return errs
}

var validReportFormats = map[string]bool{
	"federal_pdf":   true,
	"sarif":         true,
	"customer_yaml": true,
	"json":          true,
}

var validRemediationPriorities = map[string]bool{
	"cvss":                    true,
	"cvss_plus_kev":           true,
	"cvss_plus_epss":          true,
	"cvss_plus_epss_plus_kev": true,
}

func validateReporting(r *Reporting) ValidationErrors {
	var errs ValidationErrors
	if len(r.Format) == 0 {
		errs = append(errs, ValidationError{Field: "reporting.format", Message: "at least one required"})
	}
	for i, f := range r.Format {
		if !validReportFormats[f] {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("reporting.format[%d]", i),
				Message: "must be federal_pdf | sarif | customer_yaml | json",
			})
		}
	}
	if r.RemediationPriority != "" && !validRemediationPriorities[r.RemediationPriority] {
		errs = append(errs, ValidationError{
			Field:   "reporting.remediation_priority",
			Message: "unknown priority scheme",
		})
	}
	return errs
}

func validateReproducibility(r *Reproducibility) ValidationErrors {
	var errs ValidationErrors
	if r.RetainEvidenceUntil.IsZero() {
		errs = append(errs, ValidationError{
			Field:   "reproducibility.retain_evidence_until",
			Message: "required",
		})
	}
	return errs
}
