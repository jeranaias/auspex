package agent

import (
	"strings"
	"testing"
)

// TestStrategistUserPrompt_SkeletonInjects pins the v0.4.6 Layer 1
// wire-up: when the engagement goal matches a known archetype, the
// strategist user prompt should contain both:
//   - a "detected_archetype:" line surfacing the archetype name
//   - the "*** SOLVER SKELETON (...)" marker from skeletons.Render
//
// This protects against accidental removal of the skeleton call from
// strategistUserPrompt during future refactors.
func TestStrategistUserPrompt_SkeletonInjects(t *testing.T) {
	in := ProposeInput{
		EngagementID: "ENG-TEST",
		Goal:         "Recover the plaintext from this RSA challenge. n = 12345, e = 65537, ciphertext = 67890.",
	}
	prompt := strategistUserPrompt(in)
	if !strings.Contains(prompt, "detected_archetype: crypto.rsa") {
		t.Error("strategistUserPrompt missing detected_archetype line for RSA goal")
	}
	if !strings.Contains(prompt, "*** SOLVER SKELETON (crypto.rsa) ***") {
		t.Error("strategistUserPrompt missing skeleton marker for RSA goal")
	}
	if !strings.Contains(prompt, "from Crypto.Util.number import") {
		t.Error("strategistUserPrompt missing skeleton body for RSA goal")
	}
}

// TestStrategistUserPrompt_NoSkeletonWhenNoArchetype confirms generic
// goals do not get a skeleton injection.
func TestStrategistUserPrompt_NoSkeletonWhenNoArchetype(t *testing.T) {
	in := ProposeInput{
		EngagementID: "ENG-TEST",
		Goal:         "scan the target and enumerate open ports",
	}
	prompt := strategistUserPrompt(in)
	if strings.Contains(prompt, "detected_archetype:") {
		t.Error("strategistUserPrompt should NOT inject archetype line for generic recon goal")
	}
	if strings.Contains(prompt, "*** SOLVER SKELETON") {
		t.Error("strategistUserPrompt should NOT inject skeleton marker for generic recon goal")
	}
}
