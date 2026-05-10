package report

import "time"

// Narrative is the Mercury-generated prose layer wrapped around the
// raw engagement data. The four sections are the federal-grade
// deliverable's narrative spine: an executive can read just
// ExecutiveSummary; an operator reads Methodology + FindingsCommentary;
// a remediation team reads Recommendations.
//
// The narrative is OPTIONAL on a Report. Reports built without an
// agent run (operator-driven engagements with hand-written
// deliverables) leave Report.Narrative nil and the renderers skip
// the sections cleanly.
//
// Determinism: Mercury runs at temperature 0 against the rigrun
// router; same engagement data + same model version produces the
// same Narrative. Model field records which model served the run
// for audit cross-reference.
type Narrative struct {
	GeneratedBy        string                 `yaml:"generated_by" json:"generated_by"`
	Model              string                 `yaml:"model,omitempty" json:"model,omitempty"`
	GeneratedAt        time.Time              `yaml:"generated_at" json:"generated_at"`
	ExecutiveSummary   string                 `yaml:"executive_summary" json:"executive_summary"`
	Methodology        string                 `yaml:"methodology" json:"methodology"`
	FindingsCommentary []FindingCommentary    `yaml:"findings_commentary,omitempty" json:"findings_commentary,omitempty"`
	Recommendations    []Recommendation       `yaml:"recommendations,omitempty" json:"recommendations,omitempty"`
}

// FindingCommentary is one operator-readable interpretation of a
// finding, distinct from the wrapper's raw output.
type FindingCommentary struct {
	Asset      string `yaml:"asset" json:"asset"`
	Severity   string `yaml:"severity" json:"severity"`
	Commentary string `yaml:"commentary" json:"commentary"`
}

// Recommendation is one prioritized remediation guidance entry.
//
// Priority is one of: "P0" (critical/exploitable now), "P1"
// (high CVSS, validated, near-term remediation), "P2" (medium
// CVSS or thematic concentration), "P3" (hygiene / defense-in-
// depth).
type Recommendation struct {
	Priority  string `yaml:"priority" json:"priority"`
	Action    string `yaml:"action" json:"action"`
	Rationale string `yaml:"rationale" json:"rationale"`
}
