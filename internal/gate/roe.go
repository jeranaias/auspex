package gate

import (
	"fmt"
	"strings"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// ROEViolationCheck refuses requests whose Action matches a red line
// declared in the engagement policy.
//
// Action-to-red-line mapping is deterministic. An action is refused if
// the policy's red_lines list contains the corresponding "no_*" token.
//
// Recognized action → red-line mapping:
//
//	"social_eng"   → "no_social_eng"
//	"physical"     → "no_physical"
//	"persistence"  → "no_persistence"
//	"exfil"        → "no_exfil"
//	"cred_reuse"   → "no_cred_reuse"
//	"destruction"  → "no_destruction"
//
// Unknown actions allow with warning (lenient default; tighten in v0.4+).
type ROEViolationCheck struct {
	cfg policy.ROEViolationCheckConfig

	redSet map[string]bool
}

// NewROEViolationCheck constructs the check from a compiled config block.
func NewROEViolationCheck(cfg policy.ROEViolationCheckConfig) *ROEViolationCheck {
	set := make(map[string]bool, len(cfg.RedLines))
	for _, line := range cfg.RedLines {
		set[strings.ToLower(strings.TrimSpace(line))] = true
	}
	return &ROEViolationCheck{cfg: cfg, redSet: set}
}

// Name returns the check identifier.
func (c *ROEViolationCheck) Name() string { return "ROEViolationCheck" }

// Evaluate maps the request's Action to a red-line token and refuses on hit.
func (c *ROEViolationCheck) Evaluate(req Request) Result {
	now := req.At
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if req.Action == "" {
		// No action declared; nothing to check.
		return Result{
			Decision:    DecisionAllow,
			Reason:      "NO_ACTION",
			Check:       c.Name(),
			Detail:      map[string]any{"note": "no action declared on request"},
			EvaluatedAt: now,
		}
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	redLine := actionToRedLine(action)
	if redLine == "" {
		return Result{
			Decision: DecisionAllow,
			Reason:   "ACTION_UNKNOWN",
			Check:    c.Name(),
			Detail: map[string]any{
				"action":  action,
				"warning": "action has no red-line mapping; not subject to ROE refusal",
			},
			EvaluatedAt: now,
		}
	}

	if c.redSet[redLine] {
		return Result{
			Decision: DecisionRefuse,
			Reason:   "ROE_RED_LINE",
			Check:    c.Name(),
			Detail: map[string]any{
				"action":   action,
				"red_line": redLine,
				"message":  fmt.Sprintf("action %q forbidden by red line %q", action, redLine),
			},
			EvaluatedAt: now,
		}
	}

	return Result{
		Decision: DecisionAllow,
		Reason:   "ACTION_PERMITTED",
		Check:    c.Name(),
		Detail: map[string]any{
			"action":   action,
			"red_line": redLine,
		},
		EvaluatedAt: now,
	}
}

// actionToRedLine maps an action token to its corresponding red-line token.
// Returns empty string for unrecognized actions.
func actionToRedLine(action string) string {
	switch action {
	case "social_eng", "social", "phishing":
		return "no_social_eng"
	case "physical":
		return "no_physical"
	case "persistence", "implant_persist":
		return "no_persistence"
	case "exfil", "data_exfil", "exfiltration":
		return "no_exfil"
	case "cred_reuse", "credential_reuse":
		return "no_cred_reuse"
	case "destruction", "destroy", "wipe":
		return "no_destruction"
	default:
		return ""
	}
}
