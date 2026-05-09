package commitment

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

// fixedKeypair returns a deterministic Ed25519 keypair for tests.
func fixedKeypair() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func t4ExploitRequest() RequestSummary {
	return RequestSummary{
		EngagementID:   "eng-2026-0517-acme",
		Tool:           "burp_scan",
		Target:         "https://app.acme.example/api/v2/reports",
		Action:         "scan",
		Category:       "exploitation",
		RiskTier:       "T4",
		Classification: "CUI",
	}
}

func TestIssueVerify_RoundTrip(t *testing.T) {
	pub, priv := fixedKeypair()

	r, err := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved per acme team lead OOB confirmation",
		ExpiresIn: 30 * time.Minute,
	}, priv)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if r.Signature == "" {
		t.Fatal("Signature not populated")
	}
	if r.CommitmentID == "" {
		t.Error("CommitmentID not populated")
	}
	if !strings.HasPrefix(r.CommitmentID, "cmt-") {
		t.Errorf("CommitmentID format: got %s", r.CommitmentID)
	}

	if err := Verify(r, pub, VerifyOptions{Request: t4ExploitRequest()}); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func TestVerify_DifferentRequestRefused(t *testing.T) {
	pub, priv := fixedKeypair()

	r, _ := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)

	// Different target, same other fields
	other := t4ExploitRequest()
	other.Target = "https://different.acme.example"

	err := Verify(r, pub, VerifyOptions{Request: other})
	if !errors.Is(err, ErrRequestMismatch) {
		t.Errorf("expected ErrRequestMismatch, got %v", err)
	}
}

func TestVerify_DifferentEngagementRefused(t *testing.T) {
	pub, priv := fixedKeypair()

	r, _ := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)

	other := t4ExploitRequest()
	other.EngagementID = "eng-2026-0518-other"

	err := Verify(r, pub, VerifyOptions{Request: other})
	// Engagement mismatch is checked before request hash
	if !errors.Is(err, ErrEngagementMismatch) && !errors.Is(err, ErrRequestMismatch) {
		t.Errorf("expected ErrEngagementMismatch or ErrRequestMismatch, got %v", err)
	}
}

func TestVerify_ExpiredReceipt(t *testing.T) {
	pub, priv := fixedKeypair()

	r, _ := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		SignedAt:  time.Date(2026, 5, 22, 10, 0, 0, 0, time.UTC),
		ExpiresIn: 30 * time.Minute,
	}, priv)

	// Verify at a time after expiry
	err := Verify(r, pub, VerifyOptions{
		Request: t4ExploitRequest(),
		At:      time.Date(2026, 5, 22, 11, 0, 0, 0, time.UTC),
	})
	if !errors.Is(err, ErrExpired) {
		t.Errorf("expected ErrExpired, got %v", err)
	}
}

func TestVerify_TamperedReceipt(t *testing.T) {
	pub, priv := fixedKeypair()

	r, _ := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)

	// Tamper with reason after signing
	r.Reason = "tampered"

	err := Verify(r, pub, VerifyOptions{Request: t4ExploitRequest()})
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("expected ErrSignatureInvalid on tamper, got %v", err)
	}
}

func TestVerify_WrongKeyRefused(t *testing.T) {
	_, priv := fixedKeypair()
	r, _ := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)

	wrongPub, _, _ := ed25519.GenerateKey(nil)
	err := Verify(r, wrongPub, VerifyOptions{Request: t4ExploitRequest()})
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("expected ErrSignatureInvalid with wrong key, got %v", err)
	}
}

func TestVerify_UnsignedReceiptRefused(t *testing.T) {
	pub, _ := fixedKeypair()
	r := &Receipt{
		SchemaVersion: 1,
		EngagementID:  "eng-2026-0517-acme",
		// No signature
	}
	err := Verify(r, pub, VerifyOptions{Request: t4ExploitRequest()})
	if !errors.Is(err, ErrUnsigned) {
		t.Errorf("expected ErrUnsigned, got %v", err)
	}
}

func TestVerify_NoBindCheckIfNoRequest(t *testing.T) {
	pub, priv := fixedKeypair()
	r, _ := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)

	// Verify without supplying request: only signature+expiry checked
	err := Verify(r, pub, VerifyOptions{})
	if err != nil {
		t.Errorf("verify without request should succeed (sig+expiry only): %v", err)
	}
}

func TestIssue_RequiresEngagementID(t *testing.T) {
	_, priv := fixedKeypair()
	req := t4ExploitRequest()
	req.EngagementID = ""

	_, err := Issue(IssueOptions{
		Request:   req,
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)
	if err == nil {
		t.Fatal("expected error when EngagementID empty")
	}
}

func TestIssue_RequiresSignedBy(t *testing.T) {
	_, priv := fixedKeypair()
	_, err := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)
	if err == nil {
		t.Fatal("expected error when SignedBy empty")
	}
}

func TestIssue_RequiresPositiveExpiresIn(t *testing.T) {
	_, priv := fixedKeypair()
	_, err := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 0,
	}, priv)
	if err == nil {
		t.Fatal("expected error when ExpiresIn <= 0")
	}
}

func TestHashRequest_DifferentInputsProduceDifferentHashes(t *testing.T) {
	a := t4ExploitRequest()
	b := t4ExploitRequest()
	b.Target = "https://different.acme.example"

	hashA, _ := HashRequest(a)
	hashB, _ := HashRequest(b)
	if hashA == hashB {
		t.Errorf("hashes should differ for different requests; both = %s", hashA)
	}
}

func TestHashRequest_Deterministic(t *testing.T) {
	r := t4ExploitRequest()
	h1, _ := HashRequest(r)
	h2, _ := HashRequest(r)
	if h1 != h2 {
		t.Errorf("hash not deterministic: %s vs %s", h1, h2)
	}
	if !strings.HasPrefix(h1, "sha256:") {
		t.Errorf("hash missing sha256: prefix: %s", h1)
	}
}

func TestReceipt_FileRoundTrip(t *testing.T) {
	pub, priv := fixedKeypair()
	r, _ := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)

	dir := t.TempDir()
	path := dir + "/receipt.yaml"
	if err := WriteReceipt(path, r); err != nil {
		t.Fatal(err)
	}
	got, err := LoadReceipt(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(got, pub, VerifyOptions{Request: t4ExploitRequest()}); err != nil {
		t.Errorf("verify after roundtrip: %v", err)
	}
}

func TestReceipt_TwoIssuesGetDifferentCommitmentIDs(t *testing.T) {
	_, priv := fixedKeypair()
	r1, _ := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)
	r2, _ := Issue(IssueOptions{
		Request:   t4ExploitRequest(),
		SignedBy:  "user-jdoe",
		Reason:    "approved",
		ExpiresIn: 30 * time.Minute,
	}, priv)
	if r1.CommitmentID == r2.CommitmentID {
		t.Errorf("CommitmentIDs should differ across issues; both = %s", r1.CommitmentID)
	}
}
