package wrapper

import (
	"strings"
	"testing"
)

func TestGDBExec_ValidateRejectsBadParams(t *testing.T) {
	w := GDBExecWrapper{}
	cases := []struct {
		name string
		inv  Invocation
		want string
	}{
		{
			"empty target",
			Invocation{Params: map[string]any{"operation": "info_file"}},
			"target required",
		},
		{
			"missing operation",
			Invocation{Target: "/root/vuln", Params: map[string]any{}},
			"operation required",
		},
		{
			"operation not string",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": 7}},
			"must be string",
		},
		{
			"unknown operation",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "run"}},
			"operation \"run\" unknown",
		},
		{
			"disas missing function",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "disas"}},
			"requires params.function",
		},
		{
			"disas empty function",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "disas", "function": ""}},
			"non-empty string",
		},
		{
			"disas metachar in function",
			Invocation{
				Target: "/root/vuln",
				Params: map[string]any{"operation": "disas", "function": "main; run"},
			},
			"does not match symbol-name pattern",
		},
		{
			"disas semicolon injection",
			Invocation{
				Target: "/root/vuln",
				Params: map[string]any{"operation": "disas", "function": "main\nrun"},
			},
			"does not match symbol-name pattern",
		},
		{
			"target with metachar",
			Invocation{Target: "/root/vuln; rm -rf /", Params: map[string]any{"operation": "info_file"}},
			"target",
		},
		{
			"examine missing address",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "examine"}},
			"requires params.address",
		},
		{
			"examine bad address",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "examine", "address": "0xnotahex"}},
			"must be 0x-prefixed hex or decimal",
		},
		{
			"examine expression injection",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "examine", "address": "$rsp+8"}},
			"must be 0x-prefixed hex or decimal",
		},
		{
			"examine bad format",
			Invocation{
				Target: "/root/vuln",
				Params: map[string]any{"operation": "examine", "address": "0x401234", "format": "8xq"},
			},
			"format \"8xq\" invalid",
		},
		{
			"print_string missing address",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "print_string"}},
			"requires params.address",
		},
		{
			"info_functions metachar in regex",
			Invocation{
				Target: "/root/vuln",
				Params: map[string]any{"operation": "info_functions", "regex": "main; run"},
			},
			"contains disallowed metachars",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := w.Validate(tc.inv)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

// MED-4 regression: gdb_exec must refuse targets that start with
// '-' or '=' (Vexera pentest 2026-05-23, flag-smuggling vector).
func TestGDBExec_RejectsLeadingDashTarget(t *testing.T) {
	w := GDBExecWrapper{}
	cases := []string{
		"-x/tmp/evil.gdb",
		"-batch",
		"--command=/tmp/x.gdb",
		"=value",
	}
	for _, tgt := range cases {
		t.Run(tgt, func(t *testing.T) {
			err := w.Validate(Invocation{
				Target:       tgt,
				EngagementID: "eng-x",
				Params:       map[string]any{"operation": "functions"},
			})
			if err == nil {
				t.Fatalf("gdb_exec target %q must be refused (flag-smuggling)", tgt)
			}
			if !strings.Contains(err.Error(), "flag-smuggling") {
				t.Fatalf("error must cite flag-smuggling: %q", err.Error())
			}
		})
	}
}

func TestGDBExec_ValidateAcceptsAllOperations(t *testing.T) {
	w := GDBExecWrapper{}
	good := map[string]map[string]any{
		"disas":          {"operation": "disas", "function": "main"},
		"info_functions": {"operation": "info_functions"},
		"info_file":      {"operation": "info_file"},
		"info_sections":  {"operation": "info_sections"},
		"examine":        {"operation": "examine", "address": "0x401234"},
		"print_string":   {"operation": "print_string", "address": "0x4006d0"},
	}
	for _, op := range GDBOperations {
		t.Run(op, func(t *testing.T) {
			inv := Invocation{Target: "/root/vuln", Params: good[op]}
			if err := w.Validate(inv); err != nil {
				t.Errorf("operation %s: validate returned %v; expected nil", op, err)
			}
		})
	}
}

func TestGDBExec_ValidateAcceptsRegexAndFormat(t *testing.T) {
	w := GDBExecWrapper{}
	cases := []struct {
		name string
		inv  Invocation
	}{
		{"info_functions with regex", Invocation{
			Target: "/root/vuln",
			Params: map[string]any{"operation": "info_functions", "regex": "^win"},
		}},
		{"examine default format", Invocation{
			Target: "/root/vuln",
			Params: map[string]any{"operation": "examine", "address": "0x401234"},
		}},
		{"examine 8xg format", Invocation{
			Target: "/root/vuln",
			Params: map[string]any{"operation": "examine", "address": "0x401234", "format": "8xg"},
		}},
		{"examine 16b format", Invocation{
			Target: "/root/vuln",
			Params: map[string]any{"operation": "examine", "address": "0x401234", "format": "16b"},
		}},
		{"examine just count", Invocation{
			Target: "/root/vuln",
			Params: map[string]any{"operation": "examine", "address": "0x401234", "format": "4"},
		}},
		{"disas namespaced symbol", Invocation{
			Target: "/root/vuln",
			Params: map[string]any{"operation": "disas", "function": "sym.win"},
		}},
		{"decimal address", Invocation{
			Target: "/root/vuln",
			Params: map[string]any{"operation": "print_string", "address": "4196352"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := w.Validate(tc.inv); err != nil {
				t.Errorf("validate returned %v; expected nil", err)
			}
		})
	}
}

func TestRenderGDBCommands(t *testing.T) {
	cases := []struct {
		op         string
		params     map[string]any
		wantCmdSub string
	}{
		{"disas", map[string]any{"function": "main"}, "disassemble main"},
		{"disas", map[string]any{"function": "win"}, "disassemble win"},
		{"info_functions", nil, "info functions"},
		{"info_functions", map[string]any{"regex": "^win"}, "info functions ^win"},
		{"info_file", nil, "info file"},
		{"info_sections", nil, "maint info sections"},
		{"examine", map[string]any{"address": "0x401234"}, "x/8xg 0x401234"},
		{"examine", map[string]any{"address": "0x401234", "format": "16b"}, "x/16b 0x401234"},
		{"print_string", map[string]any{"address": "0x4006d0"}, "x/s 0x4006d0"},
	}
	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			cmds := renderGDBCommands(tc.op, tc.params)
			if len(cmds) == 0 {
				t.Fatalf("op %s: empty command list", tc.op)
			}
			joined := strings.Join(cmds, "; ")
			if !strings.Contains(joined, tc.wantCmdSub) {
				t.Errorf("op %s: commands %q missing %q", tc.op, joined, tc.wantCmdSub)
			}
		})
	}
}

func TestGDBOperationKnown(t *testing.T) {
	for _, op := range GDBOperations {
		if !gdbOperationKnown(op) {
			t.Errorf("listed op %q not known by helper", op)
		}
	}
	// Anything that would execute the binary must be rejected.
	for _, bad := range []string{"run", "start", "continue", "next", "step", "attach", "exec-file"} {
		if gdbOperationKnown(bad) {
			t.Errorf("execution-class op %q reported as known", bad)
		}
	}
}

func TestParseGDBInfoFunctions(t *testing.T) {
	stdout := `Non-debugging symbols:
0x0000000000401040  _init
0x0000000000401234  vuln
0x0000000000401300  main
0x00000000004013a0  win
`
	entries := parseGDBInfoFunctions(stdout)
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries, got %d", len(entries))
	}
	want := map[string]string{
		"_init": "0x0000000000401040",
		"vuln":  "0x0000000000401234",
		"main":  "0x0000000000401300",
		"win":   "0x00000000004013a0",
	}
	for _, e := range entries {
		if want[e["name"]] != e["address"] {
			t.Errorf("entry %v doesn't match expected addr %q", e, want[e["name"]])
		}
	}
}

func TestParseGDBOutput_PrintStringFlagShaped(t *testing.T) {
	stdout := `0x4006d0 <flag>: "HTB{n33dl3_1n_a_l00t_stack}"`
	findings := parseGDBOutput("print_string", stdout, "/root/lootstash")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Kind != "gdb_analysis_summary" {
		t.Errorf("kind = %q", f.Kind)
	}
	s, ok := f.Detail["string"].(string)
	if !ok || s != "HTB{n33dl3_1n_a_l00t_stack}" {
		t.Errorf("string detail = %q want %q", s, "HTB{n33dl3_1n_a_l00t_stack}")
	}
	candidates, ok := f.Detail["flag_shaped_candidates"].([]string)
	if !ok || len(candidates) == 0 {
		t.Fatalf("flag_shaped_candidates missing: %v", f.Detail)
	}
	if !strings.Contains(strings.Join(candidates, ","), "HTB{n33dl3_1n_a_l00t_stack}") {
		t.Errorf("missing HTB candidate")
	}
	if f.Severity != "medium" {
		t.Errorf("severity = %q want medium", f.Severity)
	}
}

func TestParseGDBOutput_PrintStringPlain(t *testing.T) {
	stdout := `0x402000 <msg>: "hello world"`
	findings := parseGDBOutput("print_string", stdout, "/root/vuln")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	s, ok := findings[0].Detail["string"].(string)
	if !ok || s != "hello world" {
		t.Errorf("string = %q", s)
	}
	if _, ok := findings[0].Detail["flag_shaped_candidates"]; ok {
		t.Error("plain string should NOT produce flag_shaped_candidates")
	}
}

func TestParseGDBOutput_InfoFunctions(t *testing.T) {
	stdout := `Non-debugging symbols:
0x0000000000401234  vuln
0x0000000000401300  main
0x00000000004013a0  win
`
	findings := parseGDBOutput("info_functions", stdout, "/root/vuln")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	fns, ok := findings[0].Detail["functions"].([]map[string]string)
	if !ok || len(fns) != 3 {
		t.Fatalf("functions = %v", findings[0].Detail["functions"])
	}
}

func TestParseGDBOutput_DisasCountsInsns(t *testing.T) {
	stdout := `Dump of assembler code for function main:
   0x0000000000401300 <+0>:     push   rbp
   0x0000000000401301 <+1>:     mov    rbp,rsp
   0x0000000000401304 <+4>:     call   0x401234 <vuln>
   0x0000000000401309 <+9>:     leave
   0x000000000040130a <+10>:    ret
End of assembler dump.
`
	findings := parseGDBOutput("disas", stdout, "/root/vuln")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	insns, ok := findings[0].Detail["instruction_lines"].(int)
	if !ok || insns < 5 {
		t.Errorf("instruction_lines = %v (expected >=5)", findings[0].Detail["instruction_lines"])
	}
}

func TestParseGDBOutput_ExamineFlagShaped(t *testing.T) {
	stdout := `0x4006d0:       0x7b425448      0x6c64333374    ...
ASCII: HTB{n33dl3_in_str}
`
	findings := parseGDBOutput("examine", stdout, "/root/lootstash")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	candidates, ok := findings[0].Detail["flag_shaped_candidates"].([]string)
	if !ok || len(candidates) == 0 {
		t.Fatalf("flag_shaped_candidates missing: %v", findings[0].Detail)
	}
}

func TestExtractGDBQuotedString(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`0x4006d0 <flag>: "HTB{abc}"`, "HTB{abc}"},
		{`0x4006d0: "hello"`, "hello"},
		{`no quotes here`, ""},
		{`first "one" then "two"`, "one"},
	}
	for _, tc := range cases {
		got := extractGDBQuotedString(tc.in)
		if got != tc.want {
			t.Errorf("input %q: got %q want %q", tc.in, got, tc.want)
		}
	}
}
