package control

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/commitment"
)

// issueLaunchReceipt is a test helper: an approver signs a launch-approval
// receipt for (engagement, goal, policyHash).
func issueLaunchReceipt(t *testing.T, priv ed25519.PrivateKey, signedBy, engID, goal, policyHash string) string {
	t.Helper()
	r, err := commitment.Issue(commitment.IssueOptions{
		Request:   launchRequestSummary(engID, goal, policyHash),
		SignedBy:  signedBy,
		Reason:    "test approval",
		ExpiresIn: time.Hour,
	}, priv)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	b, err := commitment.MarshalReceipt(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func TestVerifyLaunchApproval(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	s := &Server{approverKeys: map[string]ed25519.PublicKey{"alice": pub}}

	const engID, goal, policy = "eng-1", "capture flag on victim:1337", "sha256:abc"
	good := issueLaunchReceipt(t, priv, "alice", engID, goal, policy)

	t.Run("valid receipt verifies and returns signer", func(t *testing.T) {
		id, err := s.verifyLaunchApproval(good, engID, goal, policy)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if id != "alice" {
			t.Errorf("signer = %q, want alice", id)
		}
	})

	t.Run("wrong goal is rejected", func(t *testing.T) {
		if _, err := s.verifyLaunchApproval(good, engID, "a different goal", policy); err == nil {
			t.Error("expected rejection for goal mismatch, got nil")
		}
	})

	t.Run("wrong policy hash is rejected", func(t *testing.T) {
		if _, err := s.verifyLaunchApproval(good, engID, goal, "sha256:tampered"); err == nil {
			t.Error("expected rejection for policy mismatch, got nil")
		}
	})

	t.Run("unknown signer is rejected", func(t *testing.T) {
		_, otherPriv, _ := ed25519.GenerateKey(nil)
		mal := issueLaunchReceipt(t, otherPriv, "mallory", engID, goal, policy)
		if _, err := s.verifyLaunchApproval(mal, engID, goal, policy); err == nil {
			t.Error("expected rejection for unregistered approver, got nil")
		}
	})

	t.Run("signature forged under a registered name is rejected", func(t *testing.T) {
		// mallory's key signs but claims to be alice -> pubkey lookup
		// returns alice's key, signature verification fails.
		_, otherPriv, _ := ed25519.GenerateKey(nil)
		forged := issueLaunchReceipt(t, otherPriv, "alice", engID, goal, policy)
		if _, err := s.verifyLaunchApproval(forged, engID, goal, policy); err == nil {
			t.Error("expected rejection for forged signature, got nil")
		}
	})

	t.Run("garbage receipt is rejected", func(t *testing.T) {
		if _, err := s.verifyLaunchApproval("not a receipt {{{", engID, goal, policy); err == nil {
			t.Error("expected parse rejection, got nil")
		}
	})
}
