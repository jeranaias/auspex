package wrapper

import (
	"strings"
	"testing"
)

func TestRadare2Exec_ValidateRejectsBadParams(t *testing.T) {
	w := Radare2ExecWrapper{}
	cases := []struct {
		name string
		inv  Invocation
		want string
	}{
		{
			"empty target",
			Invocation{Params: map[string]any{"operation": "info"}},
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
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "decompile"}},
			"operation \"decompile\" unknown",
		},
		{
			"disas_function missing function",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "disas_function"}},
			"requires params.function",
		},
		{
			"disas_function empty function",
			Invocation{Target: "/root/vuln", Params: map[string]any{"operation": "disas_function", "function": ""}},
			"non-empty string",
		},
		{
			"disas_function metachar in function",
			Invocation{
				Target: "/root/vuln",
				Params: map[string]any{"operation": "disas_function", "function": "main; exec(/bin/sh)"},
			},
			"disallowed metachars",
		},
		{
			"target with metachar",
			Invocation{Target: "/root/vuln; rm -rf /", Params: map[string]any{"operation": "info"}},
			"target",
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

func TestRadare2Exec_ValidateAcceptsAllOperations(t *testing.T) {
	w := Radare2ExecWrapper{}
	good := map[string]map[string]any{
		"analyze":        {"operation": "analyze"},
		"strings":        {"operation": "strings"},
		"info":           {"operation": "info"},
		"functions":      {"operation": "functions"},
		"disas_function": {"operation": "disas_function", "function": "main"},
		"entropy":        {"operation": "entropy"},
		"imports":        {"operation": "imports"},
	}
	for _, op := range Radare2Operations {
		t.Run(op, func(t *testing.T) {
			inv := Invocation{Target: "/root/vuln", Params: good[op]}
			if err := w.Validate(inv); err != nil {
				t.Errorf("operation %s: validate returned %v; expected nil", op, err)
			}
		})
	}
}

func TestRenderRadare2Command(t *testing.T) {
	cases := []struct {
		op           string
		params       map[string]any
		wantCmdSub   string
		wantAnalysis bool
	}{
		{"analyze", nil, "iI;", true},
		{"strings", nil, "izz", false},
		{"info", nil, "iI", false},
		{"functions", nil, "afl", true},
		{"disas_function", map[string]any{"function": "sym.win"}, "pdf @ sym.win", true},
		{"disas_function", map[string]any{}, "pdf @ main", true}, // default fn
		{"entropy", nil, "p=", false},
		{"imports", nil, "ii", false},
	}
	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			cmd, analysis := renderRadare2Command(tc.op, tc.params)
			if !strings.Contains(cmd, tc.wantCmdSub) {
				t.Errorf("op %s: cmd %q missing %q", tc.op, cmd, tc.wantCmdSub)
			}
			if analysis != tc.wantAnalysis {
				t.Errorf("op %s: needsAnalysis = %v, want %v", tc.op, analysis, tc.wantAnalysis)
			}
		})
	}
}

func TestParseRadare2Output_FlagShapedInStrings(t *testing.T) {
	stdout := `
Num Paddr      Vaddr      Len Size Section  Type  String
000 0x00001234 0x00401234  21  22  .rodata   ascii HTB{n33dl3_1n_a_l00t_stack}
001 0x00001240 0x00401240   5   6  .rodata   ascii foo
002 0x00001250 0x00401250  18  19  .rodata   ascii picoCTF{stack_overflow}
`
	findings := parseRadare2Output("strings", stdout, "/root/lootstash")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Kind != "r2_analysis_summary" {
		t.Errorf("kind = %q", f.Kind)
	}
	candidates, ok := f.Detail["flag_shaped_candidates"].([]string)
	if !ok {
		t.Fatalf("flag_shaped_candidates missing or wrong type: %v", f.Detail)
	}
	got := strings.Join(candidates, ",")
	if !strings.Contains(got, "HTB{n33dl3_1n_a_l00t_stack}") {
		t.Errorf("missing HTB candidate in %q", got)
	}
	if !strings.Contains(got, "picoCTF{stack_overflow}") {
		t.Errorf("missing picoCTF candidate in %q", got)
	}
}

func TestParseRadare2Output_NonStringsOp(t *testing.T) {
	// info / functions / etc shouldn't carry flag_shaped_candidates
	stdout := "arch     x86\nbintype  elf\nbits     64\n"
	findings := parseRadare2Output("info", stdout, "/root/vuln")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if _, ok := findings[0].Detail["flag_shaped_candidates"]; ok {
		t.Error("info op should not produce flag_shaped_candidates")
	}
}

func TestParseRadare2Output_EntropyPackedHint(t *testing.T) {
	stdout := `0x00400000 [############################] 7.93
0x00410000 [###########################] 7.85
`
	findings := parseRadare2Output("entropy", stdout, "/root/packedaway")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	hint, ok := findings[0].Detail["high_entropy_hint"].(string)
	if !ok {
		t.Fatalf("high_entropy_hint missing or wrong type")
	}
	if !strings.Contains(hint, "upx") {
		t.Errorf("hint should mention upx; got %q", hint)
	}
}

func TestParseRadare2Output_EntropyNormalNoHint(t *testing.T) {
	stdout := `0x00400000 [#####] 5.21
0x00410000 [######] 5.35
`
	findings := parseRadare2Output("entropy", stdout, "/root/vuln")
	if _, ok := findings[0].Detail["high_entropy_hint"]; ok {
		t.Error("low-entropy binary should NOT get high_entropy_hint")
	}
}

func TestScanFlagShaped_AllPrefixes(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"prelude HTB{abc} epilogue", "HTB{abc}"},
		{"  flag{xyz}  ", "flag{xyz}"},
		{"line\npicoCTF{nested}\nline", "picoCTF{nested}"},
		{"FLAG{caps}", "FLAG{caps}"},
		{"AUSPEX{custom}", "AUSPEX{custom}"},
		{"no flag here", ""},
	}
	for _, tc := range cases {
		got := scanFlagShaped(tc.input)
		if tc.want == "" {
			if len(got) != 0 {
				t.Errorf("input %q: expected no hits, got %v", tc.input, got)
			}
			continue
		}
		joined := strings.Join(got, ",")
		if !strings.Contains(joined, tc.want) {
			t.Errorf("input %q: missing %q in hits %v", tc.input, tc.want, got)
		}
	}
}

func TestRadare2OperationKnown(t *testing.T) {
	for _, op := range Radare2Operations {
		if !radare2OperationKnown(op) {
			t.Errorf("listed op %q not known by helper", op)
		}
	}
	if radare2OperationKnown("decompile") {
		t.Error("unknown op reported as known")
	}
}
