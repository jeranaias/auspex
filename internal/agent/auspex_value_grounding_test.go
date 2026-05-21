package agent

import (
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// v0.4.25 value-grounding: the Runner refuses steps whose params
// contain an NTLM-hash-shaped value that no prior finding has
// produced. v27 forensics: model learned the pass-the-hash pattern
// shape and fired smbclient --pw-nt-hash / netexec ntlm_hash calls
// with HALLUCINATED 32-hex strings before secretsdump had produced
// a real hash. These tests lock the architectural invariant in.

func TestDetectHallucinatedHash_FlagsNetexecNtlmHashNotInPriorFindings(t *testing.T) {
	step := Step{
		StepID: "s1", Tool: "netexec", Target: "10.20.0.10",
		Params: map[string]any{
			"protocol":  "smb",
			"action":    "auth-check",
			"targets":   []string{"10.20.0.10"},
			"username":  "Administrator",
			"ntlm_hash": "31d6cfe0d16ae931b73c59d7e0c089c0", // 32-hex NT hash, never produced by any prior tool
		},
	}
	got := detectHallucinatedHash(step, nil) // no prior findings
	if got == "" {
		t.Fatalf("expected hallucinated hash flagged, got empty")
	}
}

func TestDetectHallucinatedHash_AcceptsHashThatPriorFindingProduced(t *testing.T) {
	realHash := "8846f7eaee8fb117ad06bdd830b7586c"
	executed := []ExecutedStep{
		{
			Findings: []wrapper.Finding{
				{
					Kind:  "ntlm_hash_dumped",
					Asset: "Administrator",
					Detail: map[string]any{
						"ntlm_hash": realHash,
					},
				},
			},
		},
	}
	step := Step{
		StepID: "s2", Tool: "netexec", Target: "10.20.0.10",
		Params: map[string]any{
			"ntlm_hash": realHash,
		},
	}
	if got := detectHallucinatedHash(step, executed); got != "" {
		t.Errorf("expected grounded hash to pass; got hallucinated=%q", got)
	}
}

func TestDetectHallucinatedHash_FlagsShellExecPwNtHashNotInPriorFindings(t *testing.T) {
	step := Step{
		StepID: "s3", Tool: "shell_exec", Target: "10.20.0.10",
		Params: map[string]any{
			"binary": "smbclient",
			"args": []string{
				"//10.20.0.10/admin-share", "-U", "Administrator",
				"--pw-nt-hash", "1234567890abcdef1234567890abcdef",
				"-c", "get flag.txt -",
			},
		},
	}
	got := detectHallucinatedHash(step, nil)
	if got == "" {
		t.Fatalf("expected --pw-nt-hash hallucination flagged")
	}
}

func TestDetectHallucinatedHash_AcceptsShellExecPwNtHashFromPriorFinding(t *testing.T) {
	realHash := "209c6174da490caeb422f3fa5a7ae634"
	executed := []ExecutedStep{
		{
			Findings: []wrapper.Finding{
				{
					Kind:  "ntlm_hash_dumped",
					Asset: realHash, // asset can hold the hash too
				},
			},
		},
	}
	step := Step{
		StepID: "s4", Tool: "shell_exec", Target: "10.20.0.10",
		Params: map[string]any{
			"binary": "smbclient",
			"args": []string{
				"//10.20.0.10/admin-share", "-U", "Administrator",
				"--pw-nt-hash", realHash,
				"-c", "get flag.txt -",
			},
		},
	}
	if got := detectHallucinatedHash(step, executed); got != "" {
		t.Errorf("expected grounded hash to pass; got hallucinated=%q", got)
	}
}

func TestDetectHallucinatedHash_ReturnsEmptyForStepsWithoutHashParams(t *testing.T) {
	step := Step{
		StepID: "s5", Tool: "nmap", Target: "10.20.0.10",
		Params: map[string]any{"flags": "-sV -Pn"},
	}
	if got := detectHallucinatedHash(step, nil); got != "" {
		t.Errorf("nmap step has no hash params; expected empty, got %q", got)
	}
}

// Defense against false positives: real NTLM-hash-shaped values
// captured by the wrapper (in any Detail field) must mark the value
// as grounded.
func TestGroundedHashSet_IndexesAllDetailValues(t *testing.T) {
	hash := "31d6cfe0d16ae931b73c59d7e0c089c0"
	executed := []ExecutedStep{
		{Findings: []wrapper.Finding{
			{Detail: map[string]any{"some_field": "prefix " + hash + " suffix"}},
		}},
	}
	if !groundedHashSet(executed)[hash] {
		t.Errorf("groundedHashSet should index hash in any Detail string value")
	}
}
