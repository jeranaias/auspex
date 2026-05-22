package wrapper

import "testing"

// v0.7 L1 fix regression tests: distinguish python3 file-script
// invocations (EvidenceReproduced) from python3 -c inline-code
// invocations (EvidenceHypothesis stays).
//
// Diagnostic: trainset mining 2026-05-22 captured the real Dynastic
// Trithemius flag via `python3 /root/solver.py` but L1 blocked the
// promotion because the binary wasn't in the read-command list.

func TestIsComputationalSolverInvocation_FileScript(t *testing.T) {
	cases := []struct {
		bin  string
		args []string
		want bool
	}{
		// File-script invocations: should be Reproduced
		{"python3", []string{"python3", "/root/solver.py"}, true},
		{"python3", []string{"python3", "/tmp/solve.py"}, true},
		{"python", []string{"python", "decrypt.py"}, true},
		{"perl", []string{"perl", "solver.pl"}, true},
		{"ruby", []string{"ruby", "exploit.rb"}, true},
		{"node", []string{"node", "calc.js"}, true},
		{"bash", []string{"bash", "run.sh"}, true},
		{"sage", []string{"sage", "attack.sage"}, true},

		// Inline -c invocations: should stay Hypothesis
		{"python3", []string{"python3", "-c", "print('HTB{fake}')"}, false},
		{"python3", []string{"python3", "-c", "import sys; print(sys.argv[1])"}, false},
		{"python", []string{"python", "-c", "code"}, false},
		{"perl", []string{"perl", "-e", "print 'hello'"}, false},
		{"ruby", []string{"ruby", "-e", "puts 'hi'"}, false},
		{"node", []string{"node", "-e", "console.log('hi')"}, false},
		{"bash", []string{"bash", "-c", "echo hi"}, false},

		// No script file specified (interpreter with no args): not computational
		{"python3", []string{"python3"}, false},

		// Non-interpreter binaries: not computational
		{"cat", []string{"cat", "/root/flag.txt"}, false},
		{"ls", []string{"ls", "-la"}, false},
		{"strings", []string{"strings", "/tmp/binary"}, false},
	}
	for _, tc := range cases {
		got := isComputationalSolverInvocation(tc.bin, tc.args)
		if got != tc.want {
			t.Errorf("isComputationalSolverInvocation(%q, %v) = %v, want %v",
				tc.bin, tc.args, got, tc.want)
		}
	}
}
