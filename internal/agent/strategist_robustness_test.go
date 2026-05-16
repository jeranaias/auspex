package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/jeranaias/auspex/internal/llm"
)

// PR 7.8 robustness: parser tolerates prose around the JSON.
func TestStrategist_Propose_TolersProseAroundJSON(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: "Sure, here is the plan you requested:\n\n" +
				`{"steps":[{"step_id":"s1","tool":"nmap","target":"x","action":"scan","rationale":"r"}]}` +
				"\n\nLet me know if you need anything else."},
		},
	}
	s := &Strategist{Client: stub}
	plan, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "ENG-1",
		Goal:         "scan",
	})
	if err != nil {
		t.Fatalf("Propose with prose-wrapped JSON: %v", err)
	}
	if len(plan.Steps) != 1 || plan.Steps[0].Tool != "nmap" {
		t.Errorf("expected 1 nmap step, got %+v", plan.Steps)
	}
}

// PR 7.8 robustness: parser tolerates trailing commas.
func TestStrategist_Propose_TolersTrailingCommas(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: `{"steps":[
				{"step_id":"s1","tool":"nmap","target":"x","action":"scan","rationale":"r",},
			],}`},
		},
	}
	s := &Strategist{Client: stub}
	plan, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "ENG-1",
		Goal:         "scan",
	})
	if err != nil {
		t.Fatalf("Propose with trailing commas: %v", err)
	}
	if len(plan.Steps) != 1 {
		t.Errorf("expected 1 step, got %d", len(plan.Steps))
	}
}

// PR 7.8 robustness: one-shot retry on first-call parse failure.
// Stub serves a bad response first, a good one second; the retry
// should succeed.
func TestStrategist_Propose_RetriesOnParseFailure(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{
			{Content: "I'm sorry, I cannot complete this request as JSON."},
			{Content: `{"steps":[{"step_id":"s1","tool":"nmap","target":"x","action":"scan","rationale":"r"}]}`},
		},
	}
	s := &Strategist{Client: stub}
	plan, err := s.Propose(context.Background(), ProposeInput{
		EngagementID: "ENG-1",
		Goal:         "scan",
	})
	if err != nil {
		t.Fatalf("Propose retry: %v", err)
	}
	if len(plan.Steps) != 1 || plan.Steps[0].Tool != "nmap" {
		t.Errorf("expected 1 nmap step from retry, got %+v", plan.Steps)
	}
}

// PR 7.8: confirm the system prompt is meaningfully shorter than
// before. Today's tightened prompt should be under 1500 chars
// (rough proxy for ~300 tokens). If somebody adds bloat back,
// this fails so the regression is visible in CI.
func TestStrategist_SystemPromptIsTight(t *testing.T) {
	prompt := strategistSystemPrompt(defaultStrategistTools, 10)
	if len(prompt) > 28000 {
		t.Errorf("system prompt is %d chars; should be <= 28000 (v0.4.29 added LIST-THEN-READ FORCING FUNCTION after v31 chain forensics showed agent listing share + seeing README.txt but never reading it -- 1100 chars added); (the v0.4 production target is Gemma 4 31B Dense with 32k context [now serving at max_model_len=32768 with fp8 KV]; v0.4.5+ added WRITE_FILE FORCING FUNCTION 7000->8000; v0.4.9 added per-tool usage hints 8000->12000; v0.4.10 added WRAPPER FORCING FUNCTIONS for sage_exec/pwntools_exec/sqlmap/radare2_exec after v13 evidence showed hints alone are insufficient at this weight class 12000->16000; v0.4.12 added gdb_exec usage hints + trigger for pwn/ret2win archetype 16000->17000; v0.4.14 added STOP-ON-SIMPLE-PROBE few-shot block after v22 surfaced solver-hallucinated-flag class 17000->19000; v0.4.16 added gdb_session persistent-session usage block with EnIGMA-style open/send/close workflow 19000->21000; v0.4.20 added netexec + impacket usage blocks after EXECUTE_FAILED audit revealed strategist was calling impacket without params.action against the AD lab 21000->23000; v0.4.24 added PASS-THE-HASH block after v26 surfaced post-DCSync regression to plaintext password guessing 23000->25500)",
			len(prompt))
	}
	// Sanity: it still mentions the tool list and the rationale rule.
	if !strings.Contains(prompt, "rationale") {
		t.Error("system prompt missing rationale rule")
	}
	if !strings.Contains(prompt, "synthetic_recon") {
		t.Error("system prompt missing tool list")
	}
	// Sanity: the new gdb_exec wrapper is mentioned in the tool list
	// and gets a trigger hint.
	if !strings.Contains(prompt, "gdb_exec") {
		t.Error("system prompt missing gdb_exec tool")
	}
}

// PR 7.8: confirm extractJSONObject handles the brace-counting
// edge cases independently of the full Propose path.
func TestExtractJSONObject(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", `{"a":1}`, `{"a":1}`},
		{"with_prose", "Plan: " + `{"a":1}` + " end.", `{"a":1}`},
		{"with_fence_json", "```json\n" + `{"a":1}` + "\n```", `{"a":1}`},
		{"with_fence_bare", "```\n" + `{"a":1}` + "\n```", `{"a":1}`},
		{"nested", `{"a":{"b":2}}`, `{"a":{"b":2}}`},
		{"brace_in_string", `{"a":"hello}world"}`, `{"a":"hello}world"}`},
		{"brace_escape_in_string", `{"a":"a\"b}c"}`, `{"a":"a\"b}c"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractJSONObject(tc.in)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
