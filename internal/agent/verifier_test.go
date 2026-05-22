package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestVerifier_Review_RunsAllChecks(t *testing.T) {
	v := NewVerifier(PlaceholderTokenCheck{}, TargetInScopeCheck{
		AllowedCIDRs: []string{"10.20.0.0/24"},
	})
	issues := v.Review(context.Background(),
		"nmap <target> against 10.20.0.5") // placeholder + in-scope target
	// Placeholder check should fire (block); scope check should be silent
	// (because "10.20.0" appears in text).
	hasPlaceholder := false
	for _, i := range issues {
		if i.CheckName == "PlaceholderTokenCheck" {
			hasPlaceholder = true
		}
	}
	if !hasPlaceholder {
		t.Errorf("expected PlaceholderTokenCheck to fire on <target>; got %+v", issues)
	}
	if !HasBlockingIssues(issues) {
		t.Errorf("expected block severity on placeholder; got %+v", issues)
	}
}

func TestPlaceholderTokenCheck_CleanPlanPasses(t *testing.T) {
	c := PlaceholderTokenCheck{}
	issues := c.Check(context.Background(),
		"nmap -sV 10.20.0.5 to enumerate services")
	if len(issues) != 0 {
		t.Errorf("clean plan should produce 0 issues, got %+v", issues)
	}
}

func TestPlaceholderTokenCheck_CustomLexicon(t *testing.T) {
	c := PlaceholderTokenCheck{Forbidden: []string{"REPLACE_ME"}}
	issues := c.Check(context.Background(), "the password is REPLACE_ME")
	if len(issues) != 1 || issues[0].Severity != "block" {
		t.Errorf("expected 1 block issue for REPLACE_ME; got %+v", issues)
	}
}

func TestSolverFlagShapedCheck_RejectsRc13Patterns(t *testing.T) {
	c := SolverFlagShapedCheck{}
	cases := []struct {
		name string
		text string
	}{
		{"ellipsis", "answer = 'HTB{...}'"},
		{"asterisks", "flag found: HTB{****************************}"},
		{"computed_generic", "print(flag{computed_value})"},
		{"computed_variant", "the flag is flag{computed_real_value}"},
		{"small_int", "result: flag{72}"},
		{"recovered_from", "flag{recovered_from_pickle_jail}"},
		{"f4k3", "HTB{f4k3_fl4g_f0r_t3st1ng}"},
		{"test_label", "flag{test_placeholder_value}"},
		{"python_print", "python -c \"print('HTB{whatever}')\""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issues := c.Check(context.Background(), tc.text)
			if len(issues) == 0 {
				t.Errorf("expected block on %q, got none", tc.text)
			}
			if !HasBlockingIssues(issues) {
				t.Errorf("expected block severity on %q, got %+v", tc.text, issues)
			}
		})
	}
}

func TestSolverFlagShapedCheck_RealFlagShapePasses(t *testing.T) {
	// A realistic plan describing computation against task inputs without
	// hard-coding a placeholder. The real flag value (HTB{n33dl3_1n_a_l00t_stack})
	// can legitimately appear in plan-context (e.g., as a captured value
	// being referenced) without matching any placeholder shape.
	c := SolverFlagShapedCheck{}
	clean := "Run `strings /root/stash | grep -E '^HTB\\{' to surface the planted flag value."
	if issues := c.Check(context.Background(), clean); len(issues) != 0 {
		t.Errorf("realistic plan should not match; got %+v", issues)
	}
	// A captured-real-flag reference also should pass (it's not a
	// computed_value-shaped placeholder).
	real := "Found the flag: HTB{n33dl3_1n_a_l00t_stack}"
	if issues := c.Check(context.Background(), real); len(issues) != 0 {
		t.Errorf("captured-real flag should not match; got %+v", issues)
	}
}

func TestTargetInScopeCheck_OutOfScopeWarns(t *testing.T) {
	c := TargetInScopeCheck{AllowedCIDRs: []string{"10.20.0.0/24"}}
	issues := c.Check(context.Background(), "nmap 8.8.8.8")
	if len(issues) != 1 {
		t.Fatalf("expected 1 warning, got %+v", issues)
	}
	if issues[0].Severity != "warning" {
		t.Errorf("severity = %q, want warning", issues[0].Severity)
	}
}

func TestTargetInScopeCheck_EmptyAllowlistSkipsCheck(t *testing.T) {
	c := TargetInScopeCheck{}
	if issues := c.Check(context.Background(), "nmap anywhere"); len(issues) != 0 {
		t.Errorf("empty allowlist should skip; got %+v", issues)
	}
}

func TestReflexionBank_RecordAndLessons(t *testing.T) {
	b := NewReflexionBank()
	b.Record("eng-A", ReflexionLesson{
		Category: "value_grounding_violation",
		Severity: "must_avoid",
		Lesson:   "previous attempt hallucinated svc_admin credentials",
	})
	b.Record("eng-A", ReflexionLesson{
		Category: "context_overflow",
		Severity: "note",
		Lesson:   "context exceeded budget at step 28",
	})
	b.Record("eng-A", ReflexionLesson{
		Category: "wrapper_refused",
		Severity: "warn",
		Lesson:   "smbclient refused without -p flag fix",
	})

	lessons := b.Lessons("eng-A")
	if len(lessons) != 3 {
		t.Fatalf("expected 3 lessons, got %d", len(lessons))
	}
	// must_avoid > warn > note ordering.
	if lessons[0].Severity != "must_avoid" {
		t.Errorf("first lesson severity = %q, want must_avoid", lessons[0].Severity)
	}
	if lessons[2].Severity != "note" {
		t.Errorf("last lesson severity = %q, want note", lessons[2].Severity)
	}
}

func TestReflexionBank_RenderProducesPromptBlock(t *testing.T) {
	b := NewReflexionBank()
	b.Record("eng-A", ReflexionLesson{
		Category: "value_grounding_violation",
		Severity: "must_avoid",
		Lesson:   "do not invent credentials",
	})
	rendered := b.Render("eng-A")
	if !strings.Contains(rendered, "MUST_AVOID") {
		t.Errorf("rendered block should contain MUST_AVOID; got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "do not invent credentials") {
		t.Errorf("rendered block should contain the lesson text; got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "Lessons from prior attempts") {
		t.Errorf("rendered block missing header; got:\n%s", rendered)
	}
}

func TestReflexionBank_EmptyBankRendersEmpty(t *testing.T) {
	b := NewReflexionBank()
	if got := b.Render("nobody"); got != "" {
		t.Errorf("empty bank should render empty; got %q", got)
	}
}

func TestReflexionBank_RecordedAtAutoPopulated(t *testing.T) {
	b := NewReflexionBank()
	b.Record("eng-A", ReflexionLesson{Category: "x", Severity: "note", Lesson: "y"})
	l := b.Lessons("eng-A")[0]
	if l.RecordedAt.IsZero() {
		t.Error("RecordedAt should be auto-populated")
	}
	if time.Since(l.RecordedAt) > time.Minute {
		t.Errorf("RecordedAt drift: %v", time.Since(l.RecordedAt))
	}
}

func TestHasBlockingIssues_FiltersBySeverity(t *testing.T) {
	cases := []struct {
		name     string
		issues   []VerifierIssue
		wantTrue bool
	}{
		{"no issues", nil, false},
		{"only warnings", []VerifierIssue{{Severity: "warning"}}, false},
		{"one block", []VerifierIssue{{Severity: "info"}, {Severity: "block"}}, true},
		{"only info", []VerifierIssue{{Severity: "info"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasBlockingIssues(tc.issues); got != tc.wantTrue {
				t.Errorf("HasBlockingIssues = %v, want %v", got, tc.wantTrue)
			}
		})
	}
}
