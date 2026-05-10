package wrapper

import (
	"testing"
)

func TestIsRecognizedEvidenceClass(t *testing.T) {
	for _, c := range []EvidenceClass{
		EvidenceObserved, EvidenceInferred, EvidenceHypothesis,
		EvidenceValidated, EvidenceReproduced,
	} {
		if !IsRecognizedEvidenceClass(c) {
			t.Errorf("class %q should be recognized", c)
		}
	}
	for _, c := range []EvidenceClass{"", "reproduced_lol", "weak_signal", "unknown"} {
		if IsRecognizedEvidenceClass(c) {
			t.Errorf("class %q should NOT be recognized", c)
		}
	}
}

func TestEvidenceClass_IsString(t *testing.T) {
	// Defensive: callers pass strings around; ensure the typed
	// constant survives string round-trip without losing meaning.
	got := string(EvidenceValidated)
	if got != "validated" {
		t.Errorf("EvidenceValidated = %q, want validated", got)
	}
	got = string(EvidenceClass("reproduced"))
	if got != "reproduced" {
		t.Errorf("string round-trip lost data: %q", got)
	}
}
