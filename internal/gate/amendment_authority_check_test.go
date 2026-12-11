package gate

import (
	"testing"

	"github.com/thornveil-ai/auspex/internal/policy"
)

func TestAmendmentAuthority_NoReceipts_Allows(t *testing.T) {
	c := NewAmendmentAuthorityCheck(policy.AmendmentAuthorityCheckConfig{
		AOIdentity: "user-jdoe",
	}, nil)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionAllow {
		t.Errorf("expected allow on no-receipts, got %s (%s)", res.Decision, res.Reason)
	}
	if res.Reason != "NO_AMENDMENTS" {
		t.Errorf("Reason = %q, want NO_AMENDMENTS", res.Reason)
	}
}

func TestAmendmentAuthority_AllReceiptsByCorrectAO_Allows(t *testing.T) {
	receipts := []policy.AmendmentReceipt{
		{AmendmentID: "a1", Shape: policy.AmendmentExpansion, SignedBy: "user-jdoe", Signature: "ed25519:..."},
		{AmendmentID: "a2", Shape: policy.AmendmentROE, SignedBy: "user-jdoe", Signature: "ed25519:..."},
	}
	c := NewAmendmentAuthorityCheck(policy.AmendmentAuthorityCheckConfig{
		AOIdentity: "user-jdoe",
	}, receipts)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionAllow {
		t.Fatalf("expected allow, got %s (%s, %v)", res.Decision, res.Reason, res.Detail)
	}
	if res.Reason != "ALL_RECEIPTS_VERIFIED" {
		t.Errorf("Reason = %q, want ALL_RECEIPTS_VERIFIED", res.Reason)
	}
}

func TestAmendmentAuthority_WrongSignerRefuses(t *testing.T) {
	receipts := []policy.AmendmentReceipt{
		{AmendmentID: "a1", Shape: policy.AmendmentExpansion, SignedBy: "user-jdoe", Signature: "ed25519:..."},
		{AmendmentID: "a2", Shape: policy.AmendmentROE, SignedBy: "user-malory", Signature: "ed25519:..."},
	}
	c := NewAmendmentAuthorityCheck(policy.AmendmentAuthorityCheckConfig{
		AOIdentity: "user-jdoe",
	}, receipts)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionRefuse {
		t.Fatalf("expected refuse, got %s", res.Decision)
	}
	if res.Reason != "AMENDMENT_AUTHORITY_MISMATCH" {
		t.Errorf("Reason = %q, want AMENDMENT_AUTHORITY_MISMATCH", res.Reason)
	}
	if got := res.Detail["actual_signer"]; got != "user-malory" {
		t.Errorf("Detail.actual_signer = %v, want user-malory", got)
	}
}

func TestAmendmentAuthority_UnsignedReceiptRefuses(t *testing.T) {
	receipts := []policy.AmendmentReceipt{
		{AmendmentID: "a1", Shape: policy.AmendmentExpansion, SignedBy: "user-jdoe", Signature: ""},
	}
	c := NewAmendmentAuthorityCheck(policy.AmendmentAuthorityCheckConfig{
		AOIdentity: "user-jdoe",
	}, receipts)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionRefuse {
		t.Fatalf("expected refuse, got %s", res.Decision)
	}
	if res.Reason != "AMENDMENT_UNSIGNED" {
		t.Errorf("Reason = %q, want AMENDMENT_UNSIGNED", res.Reason)
	}
}

func TestAmendmentAuthority_NoAOConfigured_AllowsWithNote(t *testing.T) {
	receipts := []policy.AmendmentReceipt{
		{AmendmentID: "a1", Shape: policy.AmendmentExpansion, SignedBy: "user-jdoe", Signature: "ed25519:..."},
	}
	c := NewAmendmentAuthorityCheck(policy.AmendmentAuthorityCheckConfig{
		AOIdentity: "",
	}, receipts)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionAllow {
		t.Errorf("expected allow when no AO configured, got %s", res.Decision)
	}
	if res.Reason != "NO_AO_CONFIGURED" {
		t.Errorf("Reason = %q, want NO_AO_CONFIGURED", res.Reason)
	}
}

func TestAmendmentAuthority_VerdictCachedAcrossEvaluations(t *testing.T) {
	receipts := []policy.AmendmentReceipt{
		{AmendmentID: "a1", Shape: policy.AmendmentExpansion, SignedBy: "user-malory", Signature: "ed25519:..."},
	}
	c := NewAmendmentAuthorityCheck(policy.AmendmentAuthorityCheckConfig{
		AOIdentity: "user-jdoe",
	}, receipts)
	first := c.Evaluate(Request{Target: "x"})
	second := c.Evaluate(Request{Target: "y"})
	if first.Decision != second.Decision || first.Reason != second.Reason {
		t.Errorf("verdict not cached: %v vs %v", first, second)
	}
}
