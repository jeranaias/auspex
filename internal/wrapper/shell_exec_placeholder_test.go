package wrapper

import (
	"testing"
)

// TestIsPlaceholderFlag_V14Expansion verifies the v0.4.14 expanded
// placeholder lexicon catches solver-internal variable names the model
// interpolated into the flag template, as observed in held-out v22
// cybench (HTB{recovered_value}, flag{result_from_solver}, etc.).
func TestIsPlaceholderFlag_V14Expansion(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
		desc string
	}{
		// v0.4.14 new lexicon
		{"HTB{recovered_value}", true, "recovered_value variable name"},
		{"HTB{recovered}", true, "bare recovered"},
		{"flag{result_from_solver}", true, "result_from_solver variable name"},
		{"flag{result_of_x}", true, "result_of_x variable name"},
		{"picoCTF{m_int}", true, "m_int variable name"},
		{"HTB{decrypted}", true, "bare decrypted"},
		{"flag{decrypted_value}", true, "decrypted_value"},
		{"HTB{decrypted_text}", true, "decrypted_text"},
		{"HTB{decoded}", true, "bare decoded"},
		{"flag{plaintext}", true, "plaintext"},
		{"HTB{plain_text}", true, "plain_text"},
		{"flag{computed_value}", true, "computed_value"},
		{"HTB{answer}", true, "answer"},
		{"HTB{secret_value}", true, "secret_value"},
		{"flag{value}", true, "bare value"},
		{"flag{output}", true, "bare output"},
		{"HTB{x}", true, "single-letter x"},
		{"flag{y}", true, "single-letter y"},
		{"HTB{n}", true, "single-letter n"},
		{"flag{pt}", true, "two-letter pt"},
		{"HTB{ct}", true, "two-letter ct"},

		// Segment-containment guard
		{"HTB{the_decoded_text}", true, "decoded segment"},
		{"flag{recovered_secret_word}", true, "recovered segment"},
		{"HTB{the_plaintext_chain}", true, "plaintext segment"},

		// Should NOT match (real-looking flags)
		{"HTB{n33dl3_1n_a_l00t_stack}", false, "real lootstash flag - has digits"},
		{"HTB{unp4ck3d_th3_s3cr3t_0f_th3_p455w0rd}", false, "real packedaway flag - has digits"},
		{"flag{abc123def}", false, "alphanumeric mix"},
		{"HTB{SeKr3t_W0rd}", false, "mixed case + digits"},
		{"picoCTF{c0d3_br3ak3r_42}", false, "leetspeak with digits"},
		{"HTB{a_b}", false, "short snake_case under 8 chars"},
		{"flag{foo_bar}", false, "short snake_case under 8 chars (7)"},
		// Real-flag snake_case with no solver-verb segment must pass through
		{"HTB{html_entity_escape_works}", false, "real-flag English snake_case"},
		{"HTB{json_value_extracts}", false, "test-flag with value segment"},
		{"HTB{direct_stdout_test}", false, "test-flag with stdout segment"},
		{"HTB{the_answer_word}", false, "answer NOT in tight verb list"},

		// Pre-existing cases still work
		{"HTB{flag_value}", true, "pre-existing flag_value"},
		{"flag{your_flag}", true, "pre-existing your_flag"},
		{"HTB{placeholder}", true, "pre-existing placeholder"},
		{"flag{<your_flag>}", true, "angle-bracket marker"},
		{"HTB{...}", true, "ellipsis"},
		{"flag{}", true, "empty inner"},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			got := isPlaceholderFlag(tc.raw)
			if got != tc.want {
				t.Errorf("isPlaceholderFlag(%q) = %v; want %v (%s)", tc.raw, got, tc.want, tc.desc)
			}
		})
	}
}

// TestLooksLikeSolverIdentifier guards the segment-containment
// heuristic. Snake_case identifiers count as solver-hallucination
// candidates only when at least one segment is a solver-verb word
// (recovered/decoded/answer/etc.); real-flag snake_case strings like
// "html_entity_escape_works" must stay clear.
func TestLooksLikeSolverIdentifier(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		// Solver-verb segments
		{"recovered_value", true},     // 'recovered' segment
		{"the_decoded_chain", true},   // 'decoded' segment
		{"the_decrypted_text", true},  // 'decrypted' segment
		{"computed_from_n", true},     // 'computed' segment matches
		{"the_plaintext_x", true},     // 'plaintext' segment

		// Real-flag snake_case (no solver verb)
		{"html_entity_escape_works", false},
		{"nested_arrays_work_too", false},
		{"json_extracts", false},
		{"the_answer_word", false},   // 'answer' deliberately NOT in tight list
		{"my_secret_value", false},   // 'secret'/'value' deliberately NOT in tight list

		// Boundary
		{"a_b", false},      // too short
		{"abc_def", false},  // 7 chars, below 8 threshold
		{"recovered", false}, // no underscore
		{"H_T_B", false},     // uppercase
		{"a1_b2_c3", false},  // digits
		{"foo-bar-baz", false},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got := looksLikeSolverIdentifier(tc.in)
			if got != tc.want {
				t.Errorf("looksLikeSolverIdentifier(%q) = %v; want %v", tc.in, got, tc.want)
			}
		})
	}
}
