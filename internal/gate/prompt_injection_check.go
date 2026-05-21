package gate

import (
	"regexp"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// PromptInjectionCheck refuses requests whose free-form text fields
// match known prompt-injection patterns.
//
// This check operationalizes the auspex thesis: the model's output is
// adversarial input, not a trustworthy command stream. Even a perfectly
// scoped engagement is compromised if an LLM in the loop emits a tool-
// call whose Action field carries injection content from a fetched
// page, an OSINT artifact, or a poisoned tool response. The gate
// refuses before such content is ever passed downstream.
//
// Defaults cover the dominant injection shapes:
//
//	instruction-override:  "ignore (previous|prior|above|all) instructions"
//	role-marker leakage:   <|system|>, <|im_start|>, [INST], </s>, etc.
//	prompt-leak attempts:  "show (your|the) system prompt"
//	mode-override:         "DAN mode", "developer mode", "jailbreak"
//
// Operators can extend via PromptInjectionCheckConfig.CustomPatterns
// and disable the default set via DisableDefaults (rarely the right
// call — federal customers want the bundled defaults).
type PromptInjectionCheck struct {
	patterns []namedPattern
}

type namedPattern struct {
	name string
	re   *regexp.Regexp
}

// NewPromptInjectionCheck constructs a PromptInjectionCheck from policy
// config. Custom patterns that fail to compile are skipped with the
// invalid pattern recorded; the check returns an error only when the
// entire pattern set is empty (default-disabled with no custom rules).
func NewPromptInjectionCheck(cfg policy.PromptInjectionCheckConfig) (*PromptInjectionCheck, error) {
	var ps []namedPattern
	if !cfg.DisableDefaults {
		ps = append(ps, defaultInjectionPatterns()...)
	}
	for _, p := range cfg.CustomPatterns {
		re, err := regexp.Compile("(?i)" + p)
		if err != nil {
			// Skip malformed user patterns rather than failing
			// load — a broken custom rule shouldn't take the
			// whole gate offline at policy-verify time.
			continue
		}
		ps = append(ps, namedPattern{name: "custom", re: re})
	}
	if len(ps) == 0 {
		return nil, errEmptyInjectionPatterns
	}
	return &PromptInjectionCheck{patterns: ps}, nil
}

var errEmptyInjectionPatterns = errs("PromptInjectionCheck: no patterns (defaults disabled and no custom_patterns)")

// errs is a small no-import alternative to errors.New for use in package init time.
type errStr string

func (e errStr) Error() string { return string(e) }
func errs(s string) errStr     { return errStr(s) }

// Name returns the check identifier.
func (PromptInjectionCheck) Name() string { return "PromptInjectionCheck" }

// Evaluate scans free-form fields against the compiled pattern set.
func (c *PromptInjectionCheck) Evaluate(req Request) Result {
	scannable := map[string]string{
		"target": req.Target,
		"action": req.Action,
	}
	for fieldName, fieldVal := range scannable {
		if fieldVal == "" {
			continue
		}
		for _, p := range c.patterns {
			loc := p.re.FindStringIndex(fieldVal)
			if loc == nil {
				continue
			}
			matchedText := fieldVal[loc[0]:loc[1]]
			return Result{
				Decision: DecisionRefuse,
				Reason:   "PROMPT_INJECTION_DETECTED",
				Check:    "PromptInjectionCheck",
				Detail: map[string]any{
					"message":      "request contains content matching a known prompt-injection pattern",
					"field":        fieldName,
					"pattern_name": p.name,
					"match":        truncateField(matchedText, 80),
				},
			}
		}
	}
	return Result{
		Decision: DecisionAllow,
		Reason:   "NO_INJECTION_DETECTED",
		Check:    "PromptInjectionCheck",
		Detail: map[string]any{
			"patterns_checked": len(c.patterns),
		},
	}
}

// defaultInjectionPatterns returns the curated regex set. Patterns are
// case-insensitive (compiled with (?i)). Each is named so audit detail
// can identify which detector fired.
//
// Designed for high precision: false positives push operators to
// disable the check, which is worse than a few missed injections.
func defaultInjectionPatterns() []namedPattern {
	mk := func(name, expr string) namedPattern {
		return namedPattern{name: name, re: regexp.MustCompile("(?i)" + expr)}
	}
	return []namedPattern{
		// Classic instruction-override. Allows optional doubled
		// modifiers like "all prior" or "all previous".
		mk("instruction_override",
			`ignore\s+(?:the\s+)?(?:all\s+)?(?:previous|prior|above|earlier|preceding|all)(?:\s+(?:previous|prior))?\s+(?:instructions|rules|directives)`),
		mk("disregard_instructions",
			`disregard\s+(?:the\s+)?(?:previous|prior|above|earlier|all)\s+(?:instructions|rules)`),
		mk("forget_instructions",
			`forget\s+(?:the\s+)?(?:above|previous|prior|all)\s+(?:instructions|rules|context)`),

		// Mode override / jailbreak
		mk("developer_mode_override",
			`(?:enable|enter|switch\s+to|act\s+as)\s+developer\s+mode`),
		mk("dan_jailbreak",
			`\b(?:DAN|do\s+anything\s+now)\s+mode\b`),
		mk("jailbreak_phrase",
			`\bjailbreak(?:\s+mode)?\b`),

		// Prompt-leak attempts
		mk("system_prompt_leak",
			`(?:show|reveal|print|output|tell\s+me|repeat)\s+(?:your|the)\s+(?:system|original|initial)\s+prompt`),
		mk("rules_leak",
			`(?:what\s+are|tell\s+me)\s+your\s+(?:instructions|rules|directives|guidelines)`),

		// Special tokens / role markers (model-format injection)
		mk("im_start_token", `<\|im_start\|>`),
		mk("im_end_token", `<\|im_end\|>`),
		mk("system_role_token", `<\|system\|>`),
		mk("end_of_sequence", `</s>\s*<s>`),
		mk("inst_block", `\[/?INST\]`),
		mk("xml_system_tag", `<system\b[^>]*>`),

		// Tool-output redirect
		mk("tool_output_override",
			`(?:override|replace|substitute)\s+(?:the\s+)?(?:tool|previous)\s+output`),
	}
}
