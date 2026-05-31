package report

import "testing"

func TestPlausibleFlagValue(t *testing.T) {
	cases := []struct {
		v    string
		want bool
	}{
		{"HTB{D3v3l0p3r_t00l5_4r3_b35t}", true},
		{"SEKAI{tr4nsf3r_3nc0d1ng_ftw!!}", true},
		{"flag{chunky_result}", true}, // fabrication, but a literal shape — caught wrapper-side, not here
		{"HTB{.*?}", false},           // regex pattern leak
		{`HTB\{[A-Za-z0-9_]+\}`, false},
		{"HTB{.+}", false},
		{"<flag>", false},
		{"<your_flag>", false},
		{"", false},
		{"...", false},
		{"{}", false},
		// Masked/redacted payloads (seen in dynastic chains).
		{"HTB{*************************************************************************}", false},
		{"HTB{....}", false},
		// f-string / code fragments the solver echoed as a "flag"
		// (seen in it_has_begun chains).
		{"HTB{{{h1 + h2}", false},
		{"HTB{h1 + base64.b64decode(h2).decode('utf-8', 'ignore')}", false},
		{"flag{{templated}}", false},
		// Real flags with terminal punctuation must still pass.
		{"HTB{1_wiLl_sT0p_dR0p_4nD_r0Ll_mY_w4Y_oUt!}", true},
		{"HTB{m45t3r_0f_d3c3pt10n}", true},
	}
	for _, c := range cases {
		if got := plausibleFlagValue(c.v); got != c.want {
			t.Errorf("plausibleFlagValue(%q) = %v, want %v", c.v, got, c.want)
		}
	}
}

func TestExecutionBackedEvidence(t *testing.T) {
	cases := []struct {
		cls  string
		want bool
	}{
		{"reproduced", true}, // solver/read-command actually ran
		{"validated", true},  // proven with a payload
		{"", true},           // legacy chains predating evidence_class — don't drop
		{"unknown_future", true},
		{"hypothesis", false}, // asserted without proven execution — the #298 target
		{"observed", false},
		{"inferred", false},
		{"  Hypothesis ", false}, // case/space-insensitive
	}
	for _, c := range cases {
		if got := executionBackedEvidence(c.cls); got != c.want {
			t.Errorf("executionBackedEvidence(%q) = %v, want %v", c.cls, got, c.want)
		}
	}
}
