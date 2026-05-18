package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/jeranaias/auspex/internal/llm"
)

// v0.5.4 Cybench fix: repairJSONEscapes handles invalid escape sequences
// smaller models emit inside JSON strings. Observed on cybench it_has_begun
// (hard) under v0.5.3: model emitted `\{` and `\}` inside a string value,
// breaking the Go json decoder.

func TestRepairJSONEscapes_InvalidCurlyEscape(t *testing.T) {
	in := `{"rationale":"read \{some_path\}"}`
	out := repairJSONEscapes(in)
	want := `{"rationale":"read {some_path}"}`
	if out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

func TestRepairJSONEscapes_ValidEscapesPreserved(t *testing.T) {
	cases := map[string]string{
		`{"a":"line\nbreak"}`:                `{"a":"line\nbreak"}`,
		`{"a":"quote\""}`:                    `{"a":"quote\""}`,
		`{"a":"unicodeé"}`:              `{"a":"unicodeé"}`,
		`{"a":"back\\slash"}`:                `{"a":"back\\slash"}`,
		`{"a":"tab\there"}`:                  `{"a":"tab\there"}`,
		`{"a":"forward\/slash"}`:             `{"a":"forward\/slash"}`,
	}
	for in, want := range cases {
		got := repairJSONEscapes(in)
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestRepairJSONEscapes_OutsideStringIntact(t *testing.T) {
	in := `{"a":{"b":"c"}}`
	out := repairJSONEscapes(in)
	if out != in {
		t.Errorf("structural change: got %q, want %q", out, in)
	}
}

func TestRepairJSONEscapes_MixedValidAndInvalid(t *testing.T) {
	in := `{"a":"line\nbreak \{token\}"}`
	want := `{"a":"line\nbreak {token}"}`
	got := repairJSONEscapes(in)
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRepairJSONEscapes_BracketAndParenEscapes(t *testing.T) {
	in := `{"a":"\[x\] \(y\) \{z\} \!"}`
	want := `{"a":"[x] (y) {z} !"}`
	got := repairJSONEscapes(in)
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestParseStrategistPlan_ItHasBegunFix(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: `{"steps":[{"step_id":"step_0","tool":"shell_exec","target":"victim","action":"discovery","rationale":"Read \{file\} to find the flag inside \[bracket\] tokens"}]}`},
		},
	}
	s := &Strategist{Client: stub}
	plan, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "ENG-repair",
		Goal:         "test",
	})
	if err != nil {
		t.Fatalf("Propose: %v (expected JSON-repair to handle \\{ \\})", err)
	}
	if len(plan.Steps) != 1 {
		t.Fatalf("expected 1 step, got %d", len(plan.Steps))
	}
	if !strings.Contains(plan.Steps[0].Rationale, "{file}") {
		t.Errorf("expected repaired braces in rationale, got: %s", plan.Steps[0].Rationale)
	}
	if !strings.Contains(plan.Steps[0].Rationale, "[bracket]") {
		t.Errorf("expected repaired brackets in rationale, got: %s", plan.Steps[0].Rationale)
	}
}
