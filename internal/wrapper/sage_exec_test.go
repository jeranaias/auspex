package wrapper

import (
	"strings"
	"testing"
)

func TestSageExec_ValidateRejectsBadParams(t *testing.T) {
	w := SageExecWrapper{}
	cases := []struct {
		name string
		inv  Invocation
		want string
	}{
		{
			"empty target",
			Invocation{Params: map[string]any{"operation": "factor", "n": 15}},
			"target required",
		},
		{
			"missing operation",
			Invocation{Target: "victim", Params: map[string]any{}},
			"operation required",
		},
		{
			"operation not a string",
			Invocation{Target: "victim", Params: map[string]any{"operation": 7}},
			"must be string",
		},
		{
			"unknown operation",
			Invocation{Target: "victim", Params: map[string]any{"operation": "fft"}},
			"operation \"fft\" unknown",
		},
		{
			"factor missing n",
			Invocation{Target: "victim", Params: map[string]any{"operation": "factor"}},
			"requires params.n",
		},
		{
			"wiener missing e",
			Invocation{Target: "victim", Params: map[string]any{"operation": "wiener", "n": 35}},
			"requires params.e",
		},
		{
			"discrete_log missing p",
			Invocation{Target: "victim", Params: map[string]any{"operation": "discrete_log", "g": 3, "h": 5}},
			"requires params.p",
		},
		{
			"mod_inverse missing a",
			Invocation{Target: "victim", Params: map[string]any{"operation": "mod_inverse", "n": 17}},
			"requires params.a",
		},
		{
			"mod_sqrt missing p",
			Invocation{Target: "victim", Params: map[string]any{"operation": "mod_sqrt", "a": 4}},
			"requires params.p",
		},
		{
			"coppersmith missing X",
			Invocation{
				Target: "victim",
				Params: map[string]any{"operation": "coppersmith", "n": 1, "e": 3, "c": 1},
			},
			"requires params.X",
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

func TestSageExec_ValidateAcceptsAllOperations(t *testing.T) {
	w := SageExecWrapper{}
	good := map[string]map[string]any{
		"factor":       {"operation": "factor", "n": 15},
		"wiener":       {"operation": "wiener", "n": 35, "e": 7},
		"discrete_log": {"operation": "discrete_log", "g": 3, "h": 5, "p": 17},
		"mod_inverse":  {"operation": "mod_inverse", "a": 3, "n": 7},
		"mod_sqrt":     {"operation": "mod_sqrt", "a": 4, "p": 7},
		"coppersmith":  {"operation": "coppersmith", "n": 1, "e": 3, "c": 1, "X": 1},
		"script":       {"operation": "script", "script": "print('RESULT:', 1+1)"},
	}
	for _, op := range SageOperations {
		t.Run(op, func(t *testing.T) {
			inv := Invocation{Target: "victim", Params: good[op]}
			if err := w.Validate(inv); err != nil {
				t.Errorf("operation %s: validate returned %v; expected nil", op, err)
			}
		})
	}
}

func TestRenderSageScript_PerOperation(t *testing.T) {
	cases := []struct {
		op          string
		params      map[string]any
		mustContain []string
		mustEndIn   string
	}{
		{
			"factor",
			map[string]any{"n": 9999},
			[]string{"n = 9999", "factor(n)"},
			"RESULT:",
		},
		{
			"wiener",
			map[string]any{"n": 35, "e": 7},
			[]string{"continued_fraction", "isqrt", "n = 35", "e = 7"},
			"RESULT:",
		},
		{
			"discrete_log",
			map[string]any{"g": 3, "h": 13, "p": 17},
			[]string{"discrete_log(F(h), F(g))", "GF(p)"},
			"RESULT:",
		},
		{
			"mod_inverse",
			map[string]any{"a": 3, "n": 7},
			[]string{"inverse_mod(a, n)", "a = 3", "n = 7"},
			"RESULT:",
		},
		{
			"mod_sqrt",
			map[string]any{"a": 4, "p": 7},
			[]string{"mod(a, p).sqrt()"},
			"RESULT:",
		},
		{
			"coppersmith",
			map[string]any{"n": 11, "e": 3, "c": 5, "X": 100},
			[]string{"PolynomialRing(Zmod(n))", "small_roots(X=X"},
			"RESULT:",
		},
	}
	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			got, err := renderSageScript(tc.op, tc.params)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			for _, snippet := range tc.mustContain {
				if !strings.Contains(got, snippet) {
					t.Errorf("missing %q in rendered\n--- script ---\n%s", snippet, got)
				}
			}
			if !strings.Contains(got, tc.mustEndIn) {
				t.Errorf("no RESULT marker in rendered\n--- script ---\n%s", got)
			}
		})
	}
}

func TestSageIntLiteral_LargeStringInteger(t *testing.T) {
	// RSA n values frequently exceed int64; ensure string form is
	// passed through as Sage Integer(...) so arbitrary-precision
	// stays intact.
	bigN := "12345678901234567890123456789012345678901234567890"
	got := sageIntLiteral(bigN)
	if !strings.Contains(got, bigN) {
		t.Errorf("string form lost: %q", got)
	}
	if !strings.HasPrefix(got, "Integer(") {
		t.Errorf("string form not wrapped in Integer(): %q", got)
	}
}

func TestParseSageResult(t *testing.T) {
	cases := []struct {
		stdout string
		want   string
		ok     bool
	}{
		{"RESULT: 7\n", "7", true},
		{"some prelude\nRESULT: 0xdeadbeef\nepilogue\n", "0xdeadbeef", true},
		{"no marker here\n", "", false},
		{"", "", false},
		{"RESULT:  spaces preserved trim ", "spaces preserved trim", true},
	}
	for _, tc := range cases {
		got, ok := parseSageResult(tc.stdout)
		if ok != tc.ok {
			t.Errorf("ok mismatch for %q: got %v want %v", tc.stdout, ok, tc.ok)
		}
		if got != tc.want {
			t.Errorf("value mismatch for %q: got %q want %q", tc.stdout, got, tc.want)
		}
	}
}

func TestSageOperationKnown(t *testing.T) {
	for _, op := range SageOperations {
		if !sageOperationKnown(op) {
			t.Errorf("listed op %q not known by helper", op)
		}
	}
	if sageOperationKnown("eigenvalues") {
		t.Error("unknown op reported as known")
	}
	if sageOperationKnown("") {
		t.Error("empty op reported as known")
	}
}
