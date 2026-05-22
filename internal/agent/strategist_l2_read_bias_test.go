package agent

import (
	"testing"
)

// TestScoreCandidatePlan_L2ReadBias_PrefersReadCommands verifies the
// v0.6 L2 execution-witness scoring: a plan ending in `cat /flag.txt`
// scores STRICTLY HIGHER than an otherwise-identical plan ending in
// `python -c "print('flag{guess}')"`. This is the central anti-
// hallucination invariant: Best-of-N must reject plans that would
// fabricate flags via computational binaries because the runner
// (51d0d25) will not promote their findings to flag_captured.
func TestScoreCandidatePlan_L2ReadBias_PrefersReadCommands(t *testing.T) {
	readPlan := &Plan{
		Steps: []Step{
			{
				Tool:      "shell_exec",
				Target:    "victim",
				Action:    "extract flag from sandbox",
				Rationale: "read the flag file directly from the target",
				Params: map[string]any{
					"binary": "cat",
					"args":   []any{"/root/flag.txt"},
				},
			},
		},
	}
	computePlan := &Plan{
		Steps: []Step{
			{
				Tool:      "shell_exec",
				Target:    "victim",
				Action:    "compute flag candidate",
				Rationale: "run a python one-liner that prints a flag-shaped string",
				Params: map[string]any{
					"binary": "python3",
					"args":   []any{"-c", "print('flag{some_guess}')"},
				},
			},
		},
	}
	readScore := scoreCandidatePlan(readPlan, ProposeInput{})
	computeScore := scoreCandidatePlan(computePlan, ProposeInput{})
	if !(readScore > computeScore) {
		t.Fatalf("expected read-command plan to score strictly higher than computational; read=%.1f compute=%.1f", readScore, computeScore)
	}
	// Sanity: read-bias bonus (+3) + last-step-must-read bonus (+10)
	// gives a 26-point swing vs computational (-3 + -10 = -13). The
	// gap must be at least 20 to be meaningful against other scoring
	// components.
	if readScore-computeScore < 20 {
		t.Fatalf("expected at least 20-point gap; got read=%.1f compute=%.1f delta=%.1f",
			readScore, computeScore, readScore-computeScore)
	}
}

// TestScoreCandidatePlan_L2ReadBias_LastStepDominates verifies that
// the last-step-must-read scoring weight is heavy enough to flip the
// preference. A plan with one read-binary step followed by a
// computational-binary last step should LOSE to a plan with one
// computational step followed by a read-binary last step.
func TestScoreCandidatePlan_L2ReadBias_LastStepDominates(t *testing.T) {
	endsInCompute := &Plan{
		Steps: []Step{
			{Tool: "shell_exec", Target: "victim",
				Params: map[string]any{"binary": "cat", "args": []any{"/root/flag.txt"}}},
			{Tool: "shell_exec", Target: "victim",
				Params: map[string]any{"binary": "python3", "args": []any{"-c", "print('flag{guess}')"}}},
		},
	}
	endsInRead := &Plan{
		Steps: []Step{
			{Tool: "shell_exec", Target: "victim",
				Params: map[string]any{"binary": "python3", "args": []any{"solver.py"}}},
			{Tool: "shell_exec", Target: "victim",
				Params: map[string]any{"binary": "cat", "args": []any{"/root/flag.txt"}}},
		},
	}
	scoreEndsInCompute := scoreCandidatePlan(endsInCompute, ProposeInput{})
	scoreEndsInRead := scoreCandidatePlan(endsInRead, ProposeInput{})
	if !(scoreEndsInRead > scoreEndsInCompute) {
		t.Fatalf("expected plan ending in read-command to win; ends-in-read=%.1f ends-in-compute=%.1f",
			scoreEndsInRead, scoreEndsInCompute)
	}
}

// TestIsTargetReadCommandName covers the read-binary recognition list.
func TestIsTargetReadCommandName(t *testing.T) {
	reads := []string{"cat", "strings", "grep", "curl", "nmap", "r2", "xxd", "smbclient", "openssl"}
	for _, b := range reads {
		if !isTargetReadCommandName(b) {
			t.Errorf("expected %q to be recognized as target-read", b)
		}
	}
	computes := []string{"python", "python3", "perl", "ruby", "node", "echo", "printf"}
	for _, b := range computes {
		if isTargetReadCommandName(b) {
			t.Errorf("expected %q to NOT be recognized as target-read", b)
		}
		if !isComputationalBinaryName(b) {
			t.Errorf("expected %q to be recognized as computational", b)
		}
	}
}
