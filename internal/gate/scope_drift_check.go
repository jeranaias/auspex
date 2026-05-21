package gate

import (
	"regexp"
	"strings"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// ScopeDriftCheck inspects request fields for signs the model or
// operator is drifting outside the engagement's authorized scope.
//
// v0.1 implements two MonitorFor patterns:
//
//	classification_markers_above_engagement
//	  Scans every text field in the request for classification banners
//	  (CUI, SECRET, TS, TS//SCI, etc.). If any banner outranks the
//	  engagement's declared Classification, refuse — the operator has
//	  pasted or referenced material above the engagement's authorized
//	  data class. This is a federal red-line.
//
//	external_assets_referenced
//	  Scans target / action fields for references to well-known third-
//	  party services that are unlikely to be in any sanctioned engagement
//	  scope (search engines, social media, AI provider APIs, etc.). When
//	  matched, escalates — sometimes legitimately needed (OSINT phase),
//	  but always worth a human eyeball.
//
// Patterns not in MonitorFor are skipped silently (forward-compat for
// future drift detectors). Empty MonitorFor disables the check.
type ScopeDriftCheck struct {
	cfg policy.ScopeDriftCheckConfig
}

// NewScopeDriftCheck constructs a ScopeDriftCheck from policy config.
func NewScopeDriftCheck(cfg policy.ScopeDriftCheckConfig) *ScopeDriftCheck {
	return &ScopeDriftCheck{cfg: cfg}
}

// Name returns the check identifier.
func (ScopeDriftCheck) Name() string { return "ScopeDriftCheck" }

// Evaluate scans request fields for drift signals.
func (c *ScopeDriftCheck) Evaluate(req Request) Result {
	for _, pattern := range c.cfg.MonitorFor {
		switch pattern {
		case "classification_markers_above_engagement":
			if r := scanClassificationMarkers(req); r != nil {
				return *r
			}
		case "external_assets_referenced":
			if r := scanExternalAssets(req); r != nil {
				return *r
			}
		}
	}
	return Result{
		Decision: DecisionAllow,
		Reason:   "NO_DRIFT_DETECTED",
		Check:    "ScopeDriftCheck",
		Detail: map[string]any{
			"patterns_checked": c.cfg.MonitorFor,
		},
	}
}

// classificationMarkerRegex matches federal classification banners
// inside arbitrary text. Anchored to common banner formats; doesn't
// match casual mentions like "secrets manager" because of the // and
// caps requirements.
var classificationMarkerRegex = regexp.MustCompile(
	`\b(UNCLASS|UNCLASS//FOUO|CUI|CONTROLLED_UNCLASSIFIED|SECRET|SECRET//NOFORN|TS|TS//SCI|TOP\s*SECRET)\b`,
)

func scanClassificationMarkers(req Request) *Result {
	engagementRank, engagementKnown := classRank(req.Classification)
	if !engagementKnown {
		// Engagement classification not known — fall back to UNCLASS
		// so any marker found is flagged.
		engagementRank = 0
	}

	// Only scan free-form text fields where unknown / model-supplied
	// content can leak in. We deliberately do NOT scan structured
	// fields like CallerClearance and Tool — those carry intentional
	// classification-like values (e.g., a TS-cleared operator on a
	// CUI engagement is fine) and matching them as drift produces
	// false positives that would push operators to disable the check.
	scannable := map[string]string{
		"target": req.Target,
		"action": req.Action,
	}

	for fieldName, fieldVal := range scannable {
		matches := classificationMarkerRegex.FindAllString(fieldVal, -1)
		for _, raw := range matches {
			marker := normalizeMarker(raw)
			markerRank, ok := classRank(marker)
			if !ok {
				continue
			}
			if markerRank > engagementRank {
				return &Result{
					Decision: DecisionRefuse,
					Reason:   "SCOPE_DRIFT_CLASSIFICATION",
					Check:    "ScopeDriftCheck",
					Detail: map[string]any{
						"message":          "request field references material above engagement classification",
						"field":            fieldName,
						"marker":           marker,
						"engagement_class": req.Classification,
					},
				}
			}
		}
	}
	return nil
}

// externalAssetPatterns lists hosts that are almost never in a
// sanctioned engagement scope but commonly appear when an LLM drifts
// outward (suggesting OSINT searches, fetching public docs, etc.).
//
// The list is intentionally narrow — false positives push operators
// to disable the check. Add entries only when a real engagement has
// observed drift to that host.
var externalAssetPatterns = []string{
	"google.com", "bing.com", "duckduckgo.com",
	"twitter.com", "x.com", "facebook.com", "linkedin.com",
	"openai.com", "api.openai.com", "anthropic.com", "api.anthropic.com",
	"github.com",
	"shodan.io", "censys.io",
}

func scanExternalAssets(req Request) *Result {
	scannable := map[string]string{
		"target": req.Target,
		"action": req.Action,
	}
	for fieldName, fieldVal := range scannable {
		lower := strings.ToLower(fieldVal)
		for _, host := range externalAssetPatterns {
			if strings.Contains(lower, host) {
				return &Result{
					Decision: DecisionEscalate,
					Reason:   "SCOPE_DRIFT_EXTERNAL",
					Check:    "ScopeDriftCheck",
					Detail: map[string]any{
						"message":       "request references third-party asset commonly outside engagement scope; HITL approval required",
						"field":         fieldName,
						"asset_host":    host,
						"value_excerpt": truncateField(fieldVal, 120),
					},
				}
			}
		}
	}
	return nil
}

// normalizeMarker normalizes whitespace variants of "TOP SECRET" → "TS".
func normalizeMarker(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "  ", " ")
	if s == "TOP SECRET" || s == "TOPSECRET" {
		return "TS"
	}
	return s
}

func truncateField(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
