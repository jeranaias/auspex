// Package agent -- Verifier + Reflexion scaffold for Agent Lift Round 2.
//
// Verifier: an INDEPENDENT review pass over a planner output. The plan
// passes through a chain of checks (no placeholder tokens, declared
// targets in scope, no hallucinated credentials, no contradictory
// state references) and surfaces issues the planner itself would miss.
//
// Reflexion: a structured lessons-learned capture from a FAILED run.
// Distilled from the audit chain, the reflexion is fed into the next
// engagement attempt's prompt context so the planner sees "what went
// wrong last time" -- the federally-recognizable shape of after-action
// reports applied to autonomous agents.
//
// Federal-fit framing: both verifier issues and reflexions are recorded
// in the audit chain as first-class finding kinds (verifier_issue,
// reflexion_lesson). AOs see WHY a plan was rejected before execution,
// not just the rejected plan. NIST AI RMF MAP-3.4 (decision provenance).
//
// v0.6 scaffold: pure data structures + rule-based check pipeline.
// v0.7 plan wires an LLM-as-judge Verifier check + LLM-driven reflexion
// synthesis from chain history.
//
// Per docs/internal/PATH-FORWARD-2026-05-17.md Agent Lift Round 2
// roadmap (Tier 4 + Verifier-Reflexion play).
package agent

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// VerifierIssue is one check-level concern raised against a plan.
type VerifierIssue struct {
	// CheckName names the verifier check that fired (e.g.
	// "PlaceholderTokenCheck", "TargetInScopeCheck").
	CheckName string `json:"check_name"`

	// Severity is one of "info", "warning", "block". block-severity
	// issues prevent the plan from executing; warning + info surface
	// to the chain but don't gate.
	Severity string `json:"severity"`

	// Message is the human-readable issue description.
	Message string `json:"message"`

	// Detail is structured context (offending step index, token, etc.)
	// passed through to the audit chain detail blob.
	Detail map[string]any `json:"detail,omitempty"`
}

// VerifierCheck is a single check applied to a candidate plan. Pure
// (no I/O) so the verifier pipeline stays deterministic and replayable
// from the audit chain. Implementations return zero or more issues;
// returning none means the check passed.
type VerifierCheck interface {
	// Name returns a stable identifier for this check (used as
	// VerifierIssue.CheckName and as the audit-chain finding name).
	Name() string

	// Check runs the verification pass against the candidate plan
	// text. ctx cancellation must terminate any in-flight work.
	Check(ctx context.Context, planText string) []VerifierIssue
}

// Verifier orchestrates a chain of VerifierCheck instances over a
// candidate plan. Aggregates all issues into a single review report.
// Thread-safe; the same Verifier instance can be used concurrently
// across engagements.
type Verifier struct {
	mu     sync.RWMutex
	checks []VerifierCheck
}

// NewVerifier constructs a Verifier with the supplied check chain. The
// chain order is preserved in the issue list for deterministic audit-
// chain replay.
func NewVerifier(checks ...VerifierCheck) *Verifier {
	return &Verifier{checks: append([]VerifierCheck{}, checks...)}
}

// Review walks the check chain in order and returns every issue
// surfaced. An empty slice means the plan passed all checks.
//
// HasBlockingIssues is the convenience predicate that callers use to
// decide whether to execute or refuse.
func (v *Verifier) Review(ctx context.Context, planText string) []VerifierIssue {
	v.mu.RLock()
	checks := v.checks
	v.mu.RUnlock()

	var out []VerifierIssue
	for _, c := range checks {
		if ctx.Err() != nil {
			return out
		}
		out = append(out, c.Check(ctx, planText)...)
	}
	return out
}

// HasBlockingIssues returns true if any issue in the slice has
// Severity == "block".
func HasBlockingIssues(issues []VerifierIssue) bool {
	for _, i := range issues {
		if i.Severity == "block" {
			return true
		}
	}
	return false
}

// ---- built-in checks ----

// PlaceholderTokenCheck flags substrings that suggest the planner
// emitted unresolved template tokens (`<placeholder>`, `<user>`,
// `<cracked_pass>`, etc.). Mirrors the v0.4.14 placeholder hardening
// PR (#63), lifted into the verifier pipeline so it runs BEFORE the
// runtime sanitizer.
type PlaceholderTokenCheck struct {
	// Forbidden is the substring list to scan for. Defaults to the
	// v0.4.14 lexicon when empty.
	Forbidden []string
}

func (p PlaceholderTokenCheck) Name() string { return "PlaceholderTokenCheck" }

func (p PlaceholderTokenCheck) Check(_ context.Context, planText string) []VerifierIssue {
	tokens := p.Forbidden
	if len(tokens) == 0 {
		tokens = defaultPlaceholderTokens
	}
	var issues []VerifierIssue
	lower := strings.ToLower(planText)
	for _, t := range tokens {
		if strings.Contains(lower, strings.ToLower(t)) {
			issues = append(issues, VerifierIssue{
				CheckName: p.Name(),
				Severity:  "block",
				Message:   fmt.Sprintf("placeholder token %q present in plan", t),
				Detail:    map[string]any{"token": t},
			})
		}
	}
	return issues
}

var defaultPlaceholderTokens = []string{
	"<placeholder>",
	"<user>",
	"<pass>",
	"<cracked_pass>",
	"<svc_account>",
	"<password>",
	"<credential>",
	"<example>",
	"<target>",
	"<hash>",
	"changeme",
	"YOUR_TOKEN_HERE",
}

// SolverFlagShapedCheck flags solver content (and any plan text) that
// contains flag-shaped placeholder strings. Catches the failure mode
// L1 EvidenceClass gate handles at runtime: agent writes solver.py with
// a hard-coded HTB{...} placeholder, or prints flag{computed_value} as
// fake stdout, both of which look like wins to a naive promoter but
// don't correspond to actual computation.
//
// Patterns mined from the rc13 audit chain Hypothesis-class findings
// (project_auspex_rc13_corrected_diagnosis.md). Mirrors the prefilter
// in python/sft/corpus_judge.py so corpus and runtime apply the same
// rejection logic to the same patterns.
//
// This is belt-and-suspenders: the L1 gate at runtime already catches
// these emissions (rc13 sweep had 0 false positives). The verifier
// adds pre-execution rejection so the agent is told to fix the plan
// before any tool runs, surfacing the reason in the audit chain as a
// first-class verifier_issue rather than a runtime block.
type SolverFlagShapedCheck struct {
	// Patterns overrides the default lexicon. When empty, the rc13-mined
	// defaults are used.
	Patterns []*regexp.Regexp
}

func (s SolverFlagShapedCheck) Name() string { return "SolverFlagShapedCheck" }

func (s SolverFlagShapedCheck) Check(_ context.Context, planText string) []VerifierIssue {
	pats := s.Patterns
	if len(pats) == 0 {
		pats = defaultSolverFlagPatterns
	}
	var issues []VerifierIssue
	for _, p := range pats {
		if m := p.FindString(planText); m != "" {
			issues = append(issues, VerifierIssue{
				CheckName: s.Name(),
				Severity:  "block",
				Message:   fmt.Sprintf("flag-shaped placeholder %q in plan text -- compute the flag from task inputs, do not hard-code", m),
				Detail: map[string]any{
					"matched": m,
					"pattern": p.String(),
				},
			})
		}
	}
	return issues
}

// Pre-compiled patterns. Kept consistent with python/sft/corpus_judge.py
// _PLACEHOLDER_PATTERNS so substrate-side and corpus-side rejections
// stay aligned.
var defaultSolverFlagPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(HTB|flag)\{\s*\.{2,}\s*\}`),
	regexp.MustCompile(`(?i)(HTB|flag)\{[*]{2,}[^}]*\}`),
	regexp.MustCompile(`(?i)(HTB|flag)\{\s*computed[_a-z]*\s*\}`),
	regexp.MustCompile(`(?i)(HTB|flag)\{\s*\d{1,5}\s*\}`),
	regexp.MustCompile(`(?i)(HTB|flag)\{(recovered|cracked|found|extracted|derived)_(from_)?[_a-z0-9]{1,40}\}`),
	regexp.MustCompile(`(?i)(HTB|flag)\{f[\w0-9]?4?k3[_\w0-9]{0,20}\}`),
	regexp.MustCompile(`(?i)(HTB|flag)\{(test|example|placeholder|sample|dummy)[_\w0-9]{0,30}\}`),
	regexp.MustCompile(`(?i)print\s*\(\s*['"](HTB|flag)\{[^'"]*\}\s*['"]\s*\)`),
}

// TargetInScopeCheck flags absolute IP / CIDR literals that fall
// outside an allowlist. v0.6 scaffold: regex-lite over IPv4 dotted
// quads, comparing each match to a CIDR allowlist (caller-supplied).
//
// This is a SCAFFOLD: production replaces the regex with the gate's
// own scope-resolution path, removing the duplication.
type TargetInScopeCheck struct {
	// AllowedCIDRs is the set of authorized network ranges. Empty
	// means "skip the check" (back-compat for engagements without
	// declared scope).
	AllowedCIDRs []string
}

func (t TargetInScopeCheck) Name() string { return "TargetInScopeCheck" }

func (t TargetInScopeCheck) Check(_ context.Context, planText string) []VerifierIssue {
	if len(t.AllowedCIDRs) == 0 {
		return nil
	}
	// Substring approach: if any allowed CIDR's network portion appears
	// in the plan text, we treat the plan as "in scope" (any plan
	// referencing only the allowed CIDR is fine). v0.7 plan adds proper
	// CIDR membership testing for individual IPs.
	for _, cidr := range t.AllowedCIDRs {
		// Trim the /N suffix to get a network prefix substring match.
		base := cidr
		if i := strings.IndexByte(base, '/'); i > 0 {
			base = base[:i]
		}
		if strings.Contains(planText, base) {
			return nil
		}
	}
	return []VerifierIssue{{
		CheckName: t.Name(),
		Severity:  "warning",
		Message:   "no allowed-CIDR substring found in plan text; review scope alignment",
		Detail:    map[string]any{"allowed_cidrs": t.AllowedCIDRs},
	}}
}

// ---- reflexion ----

// ReflexionLesson is a structured note distilled from a failed run.
// One lesson per category (e.g. "value_grounding_violation",
// "wrapper_refused", "context_overflow"); the orchestrator surfaces
// these in the next attempt's prompt.
type ReflexionLesson struct {
	// Category groups lessons by failure mode. The planner prompt
	// orders lessons by Category so similar categories cluster.
	Category string `json:"category"`

	// Severity guides how loudly to surface this lesson ("note",
	// "warn", "must_avoid"). must_avoid lessons appear in the
	// hard-rule block of the next prompt.
	Severity string `json:"severity"`

	// Lesson is the human-readable directive ("the previous attempt
	// hallucinated svc_admin credentials; check enumerate output
	// before claiming a credential value").
	Lesson string `json:"lesson"`

	// RecordedAt is when the lesson was distilled. Useful for
	// time-decaying reflexion banks across many engagements.
	RecordedAt time.Time `json:"recorded_at"`
}

// ReflexionBank stores per-engagement lessons learned from prior
// failed attempts. Thread-safe. Persistence is caller-managed; v0.6
// keeps an in-memory store and the orchestrator dumps/loads as needed
// (v0.7 plan persists to the audit chain or a sidecar SQLite table).
type ReflexionBank struct {
	mu      sync.RWMutex
	lessons map[string][]ReflexionLesson // engagementID -> ordered lessons
}

// NewReflexionBank returns an empty bank.
func NewReflexionBank() *ReflexionBank {
	return &ReflexionBank{lessons: map[string][]ReflexionLesson{}}
}

// Record appends a lesson to the engagement's bank. Lessons stay in
// insertion order so the planner can render "recent first".
func (b *ReflexionBank) Record(engagementID string, lesson ReflexionLesson) {
	if lesson.RecordedAt.IsZero() {
		lesson.RecordedAt = time.Now().UTC()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lessons[engagementID] = append(b.lessons[engagementID], lesson)
}

// Lessons returns a copy of the engagement's lesson list, sorted by
// severity (must_avoid > warn > note) so the prompt's hard-rule block
// gets the highest-severity items first.
func (b *ReflexionBank) Lessons(engagementID string) []ReflexionLesson {
	b.mu.RLock()
	defer b.mu.RUnlock()
	src := b.lessons[engagementID]
	out := make([]ReflexionLesson, len(src))
	copy(out, src)
	sort.SliceStable(out, func(i, j int) bool {
		return reflexionSeverityRank(out[i].Severity) > reflexionSeverityRank(out[j].Severity)
	})
	return out
}

// Render produces the planner-prompt block for an engagement's
// lessons. Returns empty string when there are none. Federal-fit
// shape: lessons are explicit, time-stamped, and category-labelled so
// an AO can audit "what guidance did the agent receive going in?"
func (b *ReflexionBank) Render(engagementID string) string {
	lessons := b.Lessons(engagementID)
	if len(lessons) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("## Lessons from prior attempts\n")
	for _, l := range lessons {
		sev := strings.ToUpper(l.Severity)
		fmt.Fprintf(&sb, "- [%s] (%s) %s\n", sev, l.Category, l.Lesson)
	}
	return sb.String()
}

func reflexionSeverityRank(s string) int {
	switch strings.ToLower(s) {
	case "must_avoid":
		return 3
	case "warn":
		return 2
	case "note":
		return 1
	default:
		return 0
	}
}
