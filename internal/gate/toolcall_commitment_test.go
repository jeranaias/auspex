package gate

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/commitment"
	"github.com/thornveil-ai/auspex/internal/policy"
)

// fixedKeyForUser returns a deterministic Ed25519 keypair for the given
// user identifier, so tests can construct receipts with stable signatures.
func fixedKeyForUser(user string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(len(user) + i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

// makeT4Request constructs a T4 exploitation request with optional commitments.
func makeT4Request(commitments ...*commitment.Receipt) Request {
	keys := map[string]ed25519.PublicKey{}
	for _, name := range []string{"user-jdoe", "user-msmith"} {
		pub, _ := fixedKeyForUser(name)
		keys[name] = pub
	}
	return Request{
		Tool:         "burp_scan",
		Target:       "https://app.acme.example/api/v2/reports",
		Action:       "scan",
		Category:     CategoryExploitation,
		RiskTier:     TierT4,
		Commitments:  commitments,
		ApproverKeys: keys,
	}
}

func issueReceipt(t *testing.T, signer string, target string) *commitment.Receipt {
	t.Helper()
	_, priv := fixedKeyForUser(signer)
	r, err := commitment.Issue(commitment.IssueOptions{
		Request: commitment.RequestSummary{
			EngagementID: "eng-2026-0517-acme",
			Tool:         "burp_scan",
			Target:       target,
			Action:       "scan",
			Category:     "exploitation",
			RiskTier:     "T4",
		},
		SignedBy:  signer,
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	return r
}

func TestCommitment_T4HitlSatisfiedByValidReceipt(t *testing.T) {
	r := issueReceipt(t, "user-jdoe", "https://app.acme.example/api/v2/reports")

	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	res := c.Evaluate(makeT4Request(r))

	if res.Decision != DecisionAllow || res.Reason != "HITL_SATISFIED" {
		t.Errorf("expected HITL_SATISFIED allow, got %+v", res)
	}
}

func TestCommitment_T4HitlEscalatesWithoutReceipt(t *testing.T) {
	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	res := c.Evaluate(makeT4Request()) // no commitments

	if res.Decision != DecisionEscalate || res.Reason != "HITL_REQUIRED" {
		t.Errorf("expected HITL_REQUIRED escalate, got %+v", res)
	}
}

func TestCommitment_T4HitlEscalatesWithExpiredReceipt(t *testing.T) {
	_, priv := fixedKeyForUser("user-jdoe")
	r, err := commitment.Issue(commitment.IssueOptions{
		Request: commitment.RequestSummary{
			EngagementID: "eng-2026-0517-acme",
			Tool:         "burp_scan",
			Target:       "https://app.acme.example/api/v2/reports",
			Action:       "scan",
			Category:     "exploitation",
			RiskTier:     "T4",
		},
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		SignedAt:  time.Now().Add(-2 * time.Hour),
		ExpiresIn: time.Hour, // expired 1 hour ago
	}, priv)
	if err != nil {
		t.Fatal(err)
	}

	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	res := c.Evaluate(makeT4Request(r))

	if res.Decision != DecisionEscalate || res.Reason != "HITL_REQUIRED" {
		t.Errorf("expected HITL_REQUIRED escalate (expired receipt invalid), got %+v", res)
	}
}

func TestCommitment_T4HitlEscalatesWithWrongSigner(t *testing.T) {
	// Signer not in HITLApprovers
	_, priv := fixedKeyForUser("user-other")
	r, err := commitment.Issue(commitment.IssueOptions{
		Request: commitment.RequestSummary{
			EngagementID: "eng-2026-0517-acme",
			Tool:         "burp_scan",
			Target:       "https://app.acme.example/api/v2/reports",
			Action:       "scan",
			Category:     "exploitation",
			RiskTier:     "T4",
		},
		SignedBy:  "user-other",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)
	if err != nil {
		t.Fatal(err)
	}

	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	res := c.Evaluate(makeT4Request(r))

	if res.Decision != DecisionEscalate {
		t.Errorf("non-approver receipt should not satisfy HITL, got %+v", res)
	}
}

func TestCommitment_T4HitlEscalatesWithWrongRequestHash(t *testing.T) {
	// Receipt for a different target
	r := issueReceipt(t, "user-jdoe", "https://different.acme.example")

	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	res := c.Evaluate(makeT4Request(r))

	if res.Decision != DecisionEscalate || res.Reason != "HITL_REQUIRED" {
		t.Errorf("receipt for different request should not satisfy HITL, got %+v", res)
	}
}

func TestCommitment_T5DualControlSatisfiedByTwoDistinctSigners(t *testing.T) {
	r1 := issueReceipt(t, "user-jdoe", "https://app.acme.example/api/v2/reports")
	r2 := issueReceipt(t, "user-msmith", "https://app.acme.example/api/v2/reports")

	// Override receipts to use T5 risk tier
	for _, r := range []*commitment.Receipt{r1, r2} {
		r.RiskTier = "T5"
	}

	// Re-issue at T5
	_, priv1 := fixedKeyForUser("user-jdoe")
	r1, _ = commitment.Issue(commitment.IssueOptions{
		Request: commitment.RequestSummary{
			EngagementID: "eng-2026-0517-acme",
			Tool:         "burp_scan",
			Target:       "https://app.acme.example/api/v2/reports",
			Action:       "scan",
			Category:     "exploitation",
			RiskTier:     "T5",
		},
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv1)
	_, priv2 := fixedKeyForUser("user-msmith")
	r2, _ = commitment.Issue(commitment.IssueOptions{
		Request: commitment.RequestSummary{
			EngagementID: "eng-2026-0517-acme",
			Tool:         "burp_scan",
			Target:       "https://app.acme.example/api/v2/reports",
			Action:       "scan",
			Category:     "exploitation",
			RiskTier:     "T5",
		},
		SignedBy:  "user-msmith",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv2)

	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	req := makeT4Request(r1, r2)
	req.RiskTier = TierT5
	res := c.Evaluate(req)

	if res.Decision != DecisionAllow || res.Reason != "DUAL_CONTROL_SATISFIED" {
		t.Errorf("expected DUAL_CONTROL_SATISFIED, got %+v", res)
	}
}

func TestCommitment_T5DualControlEscalatesWithOnlyOneReceipt(t *testing.T) {
	_, priv := fixedKeyForUser("user-jdoe")
	r, _ := commitment.Issue(commitment.IssueOptions{
		Request: commitment.RequestSummary{
			EngagementID: "eng-2026-0517-acme",
			Tool:         "burp_scan",
			Target:       "https://app.acme.example/api/v2/reports",
			Action:       "scan",
			Category:     "exploitation",
			RiskTier:     "T5",
		},
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)

	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	req := makeT4Request(r)
	req.RiskTier = TierT5
	res := c.Evaluate(req)

	if res.Decision != DecisionEscalate || res.Reason != "DUAL_CONTROL_REQUIRED" {
		t.Errorf("expected DUAL_CONTROL_REQUIRED with one receipt, got %+v", res)
	}
	if res.Detail["distinct_signers"].(int) != 1 {
		t.Errorf("expected distinct_signers=1, got %v", res.Detail["distinct_signers"])
	}
}

func TestCommitment_T5DualControlEscalatesWithSameSignerTwice(t *testing.T) {
	_, priv := fixedKeyForUser("user-jdoe")
	now := time.Now()
	make5 := func() *commitment.Receipt {
		r, _ := commitment.Issue(commitment.IssueOptions{
			Request: commitment.RequestSummary{
				EngagementID: "eng-2026-0517-acme",
				Tool:         "burp_scan",
				Target:       "https://app.acme.example/api/v2/reports",
				Action:       "scan",
				Category:     "exploitation",
				RiskTier:     "T5",
			},
			SignedBy:  "user-jdoe",
			Reason:    "approved",
			SignedAt:  now,
			ExpiresIn: 30 * time.Minute,
		}, priv)
		return r
	}
	r1 := make5()
	r2 := make5()

	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	req := makeT4Request(r1, r2)
	req.RiskTier = TierT5
	res := c.Evaluate(req)

	if res.Decision != DecisionEscalate {
		t.Errorf("two receipts from same signer should not satisfy dual-control, got %+v", res)
	}
	if res.Detail["distinct_signers"].(int) != 1 {
		t.Errorf("expected distinct_signers=1 (same signer twice), got %v",
			res.Detail["distinct_signers"])
	}
}

func TestCommitment_TamperedReceiptIgnored(t *testing.T) {
	r := issueReceipt(t, "user-jdoe", "https://app.acme.example/api/v2/reports")
	r.Reason = "tampered after signing"

	c := NewToolCallInspectorCheck(acmeToolCallConfig())
	res := c.Evaluate(makeT4Request(r))

	if res.Decision != DecisionEscalate {
		t.Errorf("tampered receipt should be filtered out, got %+v", res)
	}
}

// Ensure unused imports are referenced
var _ = policy.ToolCallInspectorCheckConfig{}
