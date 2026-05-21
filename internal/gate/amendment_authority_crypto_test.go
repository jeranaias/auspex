package gate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
	"gopkg.in/yaml.v3"
)

// fixedAmendmentResolver is a tiny in-memory resolver for tests.
// Production wires amendmentstore.SQLiteStore.ResolveAmendment.
type fixedAmendmentResolver struct {
	bodies map[string][]byte
	err    error
}

func (r *fixedAmendmentResolver) ResolveAmendment(id string) ([]byte, error) {
	if r.err != nil {
		return nil, r.err
	}
	body, ok := r.bodies[id]
	if !ok {
		return nil, errors.New("not found")
	}
	return body, nil
}

// signedAmendmentFixture creates a signed Amendment, returns its
// canonical YAML bytes plus the AO public key in PKIX PEM form.
func signedAmendmentFixture(t *testing.T, id, engagementID string) ([]byte, string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &policy.Amendment{
		SchemaVersion: policy.SchemaVersion,
		AmendmentID:   id,
		EngagementID:  engagementID,
		BaseHash:      "sha256:0000",
		Shape:         policy.AmendmentExpansion,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Date(2026, 5, 17, 12, 0, 0, 0, time.UTC),
		Reason:        "expand scope",
		Expansion:     &policy.ExpansionDiff{AddNetworks: []string{"203.0.113.0/24"}},
	}
	if err := policy.SignAmendment(a, priv, "user-jdoe", time.Date(2026, 5, 17, 13, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	body, err := yaml.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}))
	return body, pemStr, pub
}

// receiptFromSignedAmendment builds an AmendmentReceipt mirroring
// the one ApplyAmendment would have written when the amendment
// was applied to the base policy. We don't need the full chain
// link bookkeeping here because the test focuses on the
// AmendmentAuthorityCheck's behavior, not the apply pipeline.
func receiptFromSignedAmendment(body []byte) policy.AmendmentReceipt {
	var a policy.Amendment
	_ = yaml.Unmarshal(body, &a)
	return policy.AmendmentReceipt{
		AmendmentID:   a.AmendmentID,
		Shape:         a.Shape,
		BaseHash:      a.BaseHash,
		AmendmentHash: "sha256:dummy",
		AfterHash:     "sha256:dummy_after",
		SignedBy:      a.SignedBy,
		Signature:     a.Signature,
	}
}

func TestAmendmentAuthority_CryptoMode_AcceptsValidSignature(t *testing.T) {
	body, aoPubPEM, _ := signedAmendmentFixture(t, "amd-001", "eng-1")
	receipts := []policy.AmendmentReceipt{receiptFromSignedAmendment(body)}
	resolver := &fixedAmendmentResolver{bodies: map[string][]byte{"amd-001": body}}

	c := NewAmendmentAuthorityCheckWithResolver(policy.AmendmentAuthorityCheckConfig{
		AOIdentity:     "user-jdoe",
		AOPublicKeyPEM: aoPubPEM,
	}, receipts, resolver)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionAllow {
		t.Fatalf("expected allow, got %s (%s) detail=%v", res.Decision, res.Reason, res.Detail)
	}
	if res.Reason != "ALL_RECEIPTS_VERIFIED" {
		t.Errorf("Reason = %q", res.Reason)
	}
	if res.Detail["mode"] != "cryptographic" {
		t.Errorf("Mode = %v, want cryptographic", res.Detail["mode"])
	}
}

func TestAmendmentAuthority_CryptoMode_RefusesTamperedSignature(t *testing.T) {
	body, aoPubPEM, _ := signedAmendmentFixture(t, "amd-002", "eng-1")
	receipts := []policy.AmendmentReceipt{receiptFromSignedAmendment(body)}
	// Tamper with the stored amendment body — re-Reason makes
	// the canonical bytes diverge from what the signature covers.
	tampered := []byte{}
	tampered = append(tampered, body...)
	for i, b := range tampered {
		if b == 'e' && i+10 < len(tampered) && string(tampered[i:i+12]) == "expand scope" {
			tampered[i] = 'X'
			break
		}
	}
	resolver := &fixedAmendmentResolver{bodies: map[string][]byte{"amd-002": tampered}}

	c := NewAmendmentAuthorityCheckWithResolver(policy.AmendmentAuthorityCheckConfig{
		AOIdentity:     "user-jdoe",
		AOPublicKeyPEM: aoPubPEM,
	}, receipts, resolver)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionRefuse {
		t.Fatalf("expected refuse on tampered body, got %s (%s)", res.Decision, res.Reason)
	}
	if res.Reason != "AMENDMENT_SIGNATURE_INVALID" {
		t.Errorf("Reason = %q, want AMENDMENT_SIGNATURE_INVALID", res.Reason)
	}
}

func TestAmendmentAuthority_CryptoMode_RefusesMissingResolverEntry(t *testing.T) {
	body, aoPubPEM, _ := signedAmendmentFixture(t, "amd-003", "eng-1")
	receipts := []policy.AmendmentReceipt{receiptFromSignedAmendment(body)}
	resolver := &fixedAmendmentResolver{bodies: map[string][]byte{}}

	c := NewAmendmentAuthorityCheckWithResolver(policy.AmendmentAuthorityCheckConfig{
		AOIdentity:     "user-jdoe",
		AOPublicKeyPEM: aoPubPEM,
	}, receipts, resolver)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionRefuse {
		t.Fatalf("expected refuse on missing amendment, got %s", res.Decision)
	}
	if res.Reason != "AMENDMENT_RESOLVE_FAILED" {
		t.Errorf("Reason = %q, want AMENDMENT_RESOLVE_FAILED", res.Reason)
	}
}

func TestAmendmentAuthority_CryptoMode_RefusesIDMismatch(t *testing.T) {
	body, aoPubPEM, _ := signedAmendmentFixture(t, "amd-real", "eng-1")
	// Receipt claims amd-substituted but resolver returns the
	// real amendment under that key.
	receipt := receiptFromSignedAmendment(body)
	receipt.AmendmentID = "amd-substituted"
	resolver := &fixedAmendmentResolver{bodies: map[string][]byte{"amd-substituted": body}}

	c := NewAmendmentAuthorityCheckWithResolver(policy.AmendmentAuthorityCheckConfig{
		AOIdentity:     "user-jdoe",
		AOPublicKeyPEM: aoPubPEM,
	}, []policy.AmendmentReceipt{receipt}, resolver)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionRefuse {
		t.Fatalf("expected refuse on ID mismatch, got %s", res.Decision)
	}
	if res.Reason != "AMENDMENT_ID_MISMATCH" {
		t.Errorf("Reason = %q, want AMENDMENT_ID_MISMATCH", res.Reason)
	}
}

func TestAmendmentAuthority_CryptoMode_RefusesMalformedAOPublicKey(t *testing.T) {
	body, _, _ := signedAmendmentFixture(t, "amd-005", "eng-1")
	receipts := []policy.AmendmentReceipt{receiptFromSignedAmendment(body)}
	resolver := &fixedAmendmentResolver{bodies: map[string][]byte{"amd-005": body}}

	c := NewAmendmentAuthorityCheckWithResolver(policy.AmendmentAuthorityCheckConfig{
		AOIdentity:     "user-jdoe",
		AOPublicKeyPEM: "-----BEGIN PUBLIC KEY-----\nGARBAGE\n-----END PUBLIC KEY-----\n",
	}, receipts, resolver)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionRefuse {
		t.Fatalf("expected refuse on malformed AO key, got %s", res.Decision)
	}
	if res.Reason != "AMENDMENT_AO_KEY_INVALID" {
		t.Errorf("Reason = %q, want AMENDMENT_AO_KEY_INVALID", res.Reason)
	}
}

func TestAmendmentAuthority_FallsBackToStructuralWhenResolverNil(t *testing.T) {
	body, aoPubPEM, _ := signedAmendmentFixture(t, "amd-006", "eng-1")
	receipts := []policy.AmendmentReceipt{receiptFromSignedAmendment(body)}

	// resolver=nil; AOPublicKeyPEM set but unused.
	c := NewAmendmentAuthorityCheckWithResolver(policy.AmendmentAuthorityCheckConfig{
		AOIdentity:     "user-jdoe",
		AOPublicKeyPEM: aoPubPEM,
	}, receipts, nil)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionAllow {
		t.Fatalf("expected allow in structural mode, got %s (%s)", res.Decision, res.Reason)
	}
	if res.Detail["mode"] != "structural" {
		t.Errorf("Mode = %v, want structural", res.Detail["mode"])
	}
}

func TestAmendmentAuthority_FallsBackToStructuralWhenAOKeyAbsent(t *testing.T) {
	body, _, _ := signedAmendmentFixture(t, "amd-007", "eng-1")
	receipts := []policy.AmendmentReceipt{receiptFromSignedAmendment(body)}
	resolver := &fixedAmendmentResolver{bodies: map[string][]byte{"amd-007": body}}

	// resolver set, but AOPublicKeyPEM empty.
	c := NewAmendmentAuthorityCheckWithResolver(policy.AmendmentAuthorityCheckConfig{
		AOIdentity:     "user-jdoe",
		AOPublicKeyPEM: "",
	}, receipts, resolver)
	res := c.Evaluate(Request{})
	if res.Decision != DecisionAllow {
		t.Fatalf("expected allow, got %s", res.Decision)
	}
	if res.Detail["mode"] != "structural" {
		t.Errorf("Mode = %v, want structural", res.Detail["mode"])
	}
}
