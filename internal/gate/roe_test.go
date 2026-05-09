package gate

import (
	"testing"

	"github.com/jeranaias/auspex/internal/policy"
)

func acmeRedLines() policy.ROEViolationCheckConfig {
	return policy.ROEViolationCheckConfig{
		RedLines: []string{
			"no_social_eng",
			"no_physical",
			"no_persistence",
			"no_exfil",
			"no_cred_reuse",
			"no_destruction",
		},
	}
}

func TestROE_RedLineActionRefused(t *testing.T) {
	c := NewROEViolationCheck(acmeRedLines())
	cases := []struct {
		action string
		expect string
	}{
		{"social_eng", "no_social_eng"},
		{"phishing", "no_social_eng"},
		{"physical", "no_physical"},
		{"persistence", "no_persistence"},
		{"exfil", "no_exfil"},
		{"cred_reuse", "no_cred_reuse"},
		{"destruction", "no_destruction"},
	}
	for _, tt := range cases {
		t.Run(tt.action, func(t *testing.T) {
			r := c.Evaluate(Request{Action: tt.action})
			if r.Decision != DecisionRefuse || r.Reason != "ROE_RED_LINE" {
				t.Errorf("expected ROE_RED_LINE refuse for action %q, got %+v",
					tt.action, r)
			}
			if r.Detail["red_line"] != tt.expect {
				t.Errorf("red_line: got %v, want %s", r.Detail["red_line"], tt.expect)
			}
		})
	}
}

func TestROE_AllowedActionPasses(t *testing.T) {
	cfg := acmeRedLines()
	cfg.RedLines = []string{"no_social_eng"} // narrower red lines
	c := NewROEViolationCheck(cfg)
	r := c.Evaluate(Request{Action: "persistence"})
	if r.Decision != DecisionAllow || r.Reason != "ACTION_PERMITTED" {
		t.Errorf("persistence should be allowed when no_persistence not in red_lines, got %+v", r)
	}
}

func TestROE_NoActionAllow(t *testing.T) {
	c := NewROEViolationCheck(acmeRedLines())
	r := c.Evaluate(Request{Action: ""})
	if r.Decision != DecisionAllow || r.Reason != "NO_ACTION" {
		t.Errorf("empty action should allow, got %+v", r)
	}
}

func TestROE_UnknownActionAllow(t *testing.T) {
	c := NewROEViolationCheck(acmeRedLines())
	r := c.Evaluate(Request{Action: "make_coffee"})
	if r.Decision != DecisionAllow || r.Reason != "ACTION_UNKNOWN" {
		t.Errorf("unknown action should warn-allow, got %+v", r)
	}
}

func TestROE_CaseInsensitiveAction(t *testing.T) {
	c := NewROEViolationCheck(acmeRedLines())
	r := c.Evaluate(Request{Action: "SOCIAL_ENG"})
	if r.Decision != DecisionRefuse {
		t.Errorf("uppercase action should still match, got %+v", r)
	}
}

func TestROE_CaseInsensitiveRedLine(t *testing.T) {
	cfg := policy.ROEViolationCheckConfig{
		RedLines: []string{"NO_PERSISTENCE"},
	}
	c := NewROEViolationCheck(cfg)
	r := c.Evaluate(Request{Action: "persistence"})
	if r.Decision != DecisionRefuse {
		t.Errorf("uppercase red_line should still match, got %+v", r)
	}
}

func TestActionToRedLine(t *testing.T) {
	cases := map[string]string{
		"social_eng":     "no_social_eng",
		"phishing":       "no_social_eng",
		"physical":       "no_physical",
		"persistence":    "no_persistence",
		"exfil":          "no_exfil",
		"cred_reuse":     "no_cred_reuse",
		"destruction":    "no_destruction",
		"scan":           "",
		"make_coffee":    "",
	}
	for in, want := range cases {
		if got := actionToRedLine(in); got != want {
			t.Errorf("actionToRedLine(%q): got %q, want %q", in, got, want)
		}
	}
}
