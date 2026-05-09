package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

// fixtureBasePolicy compiles testdata/valid/acme-external.yaml into a
// signet policy without re-running the validate step. Used as the
// starting point for amendment apply tests.
func fixtureBasePolicy(t *testing.T) *SignetPolicy {
	t.Helper()
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	policy, err := Compile(doc, DefaultCompileOptions())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return policy
}

func TestApplyAmendment_ExpansionAddsInScopeNetwork(t *testing.T) {
	base := fixtureBasePolicy(t)
	baseHash, _ := CanonicalSignetHash(base)

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a := &Amendment{
		SchemaVersion: SchemaVersion,
		AmendmentID:   "amd-001",
		EngagementID:  base.EngagementID,
		BaseHash:      baseHash,
		Shape:         AmendmentExpansion,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Now(),
		Reason:        "Customer added 198.51.101.0/24 mid-engagement",
		Expansion: &ExpansionDiff{
			AddNetworks: []string{"198.51.101.0/24"},
		},
	}
	if err := SignAmendment(a, priv, "ao-jdoe", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAmendmentSignature(a, pub); err != nil {
		t.Fatal(err)
	}

	applied, err := ApplyAmendment(base, a)
	if err != nil {
		t.Fatalf("ApplyAmendment: %v", err)
	}
	if applied.Signature != "" {
		t.Error("applied policy should be unsigned")
	}
	if len(applied.AmendmentReceipts) != 1 {
		t.Fatalf("receipts = %d, want 1", len(applied.AmendmentReceipts))
	}
	r := applied.AmendmentReceipts[0]
	if r.AmendmentID != a.AmendmentID || r.Shape != AmendmentExpansion {
		t.Errorf("receipt mismatch: %+v", r)
	}
	if r.BaseHash != baseHash {
		t.Errorf("receipt.BaseHash = %s, want %s", r.BaseHash, baseHash)
	}

	// Confirm the new CIDR is now in the OOSAddressCheck in-scope list.
	cfg := getOrCreateOOS(applied)
	found := false
	for _, n := range cfg.InScopeNetworks {
		if n == "198.51.101.0/24" {
			found = true
		}
	}
	if !found {
		t.Errorf("expansion did not add network: %v", cfg.InScopeNetworks)
	}
}

func TestApplyAmendment_RejectsBaseHashMismatch(t *testing.T) {
	base := fixtureBasePolicy(t)
	a := &Amendment{
		SchemaVersion: SchemaVersion,
		AmendmentID:   "amd-bad",
		EngagementID:  base.EngagementID,
		BaseHash:      "sha256:0000000000",
		Shape:         AmendmentROE,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Now(),
		Reason:        "wrong base",
		ROE: &ROEDiff{
			AddRedLines: []string{"no_data_exfil_test"},
		},
	}
	if _, err := ApplyAmendment(base, a); !errors.Is(err, ErrAmendmentBaseHashMismatch) {
		t.Fatalf("expected ErrAmendmentBaseHashMismatch, got %v", err)
	}
}

func TestApplyAmendment_ContractionAppendsToOOS(t *testing.T) {
	base := fixtureBasePolicy(t)
	baseHash, _ := CanonicalSignetHash(base)
	a := &Amendment{
		SchemaVersion: SchemaVersion,
		AmendmentID:   "amd-contract",
		EngagementID:  base.EngagementID,
		BaseHash:      baseHash,
		Shape:         AmendmentContraction,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Now(),
		Reason:        "Customer pulled subnet from scope",
		Contraction: &ContractionDiff{
			RemoveNetworks: []string{"198.51.100.128/25"},
		},
	}
	applied, err := ApplyAmendment(base, a)
	if err != nil {
		t.Fatalf("ApplyAmendment: %v", err)
	}
	cfg := getOrCreateOOS(applied)
	found := false
	for _, n := range cfg.OutOfScopeNetworks {
		if n == "198.51.100.128/25" {
			found = true
		}
	}
	if !found {
		t.Errorf("contraction did not add to OOS: %v", cfg.OutOfScopeNetworks)
	}
}

func TestApplyAmendment_ROEAddsRedLine(t *testing.T) {
	base := fixtureBasePolicy(t)
	baseHash, _ := CanonicalSignetHash(base)
	a := &Amendment{
		SchemaVersion: SchemaVersion,
		AmendmentID:   "amd-roe",
		EngagementID:  base.EngagementID,
		BaseHash:      baseHash,
		Shape:         AmendmentROE,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Now(),
		Reason:        "Add no_admin_brute_force",
		ROE: &ROEDiff{
			AddRedLines: []string{"no_admin_brute_force"},
		},
	}
	applied, err := ApplyAmendment(base, a)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range applied.Pipeline {
		if c.Check != "ROEViolationCheck" {
			continue
		}
		cfg, ok := c.Config.(ROEViolationCheckConfig)
		if !ok {
			t.Fatalf("ROEViolationCheck config wrong type: %T", c.Config)
		}
		found := false
		for _, rl := range cfg.RedLines {
			if rl == "no_admin_brute_force" {
				found = true
			}
		}
		if !found {
			t.Errorf("red line not added: %v", cfg.RedLines)
		}
		return
	}
	t.Fatal("ROEViolationCheck not found in pipeline")
}

func TestApplyAmendment_ChainsReceiptsAcrossSequentialAmendments(t *testing.T) {
	base := fixtureBasePolicy(t)
	baseHash, _ := CanonicalSignetHash(base)

	_, priv, _ := ed25519.GenerateKey(rand.Reader)

	a1 := &Amendment{
		SchemaVersion: SchemaVersion,
		AmendmentID:   "amd-1",
		EngagementID:  base.EngagementID,
		BaseHash:      baseHash,
		Shape:         AmendmentExpansion,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Now(),
		Reason:        "first",
		Expansion: &ExpansionDiff{
			AddNetworks: []string{"203.0.113.0/24"},
		},
	}
	if err := SignAmendment(a1, priv, "ao-jdoe", time.Now()); err != nil {
		t.Fatal(err)
	}
	mid, err := ApplyAmendment(base, a1)
	if err != nil {
		t.Fatalf("apply 1: %v", err)
	}
	// The next amendment's base_hash is the prior receipt's AfterHash
	// — the contract documented on ApplyAmendment.
	midHash := mid.AmendmentReceipts[0].AfterHash

	a2 := &Amendment{
		SchemaVersion: SchemaVersion,
		AmendmentID:   "amd-2",
		EngagementID:  base.EngagementID,
		BaseHash:      midHash,
		Shape:         AmendmentExpansion,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Now(),
		Reason:        "second",
		Expansion: &ExpansionDiff{
			AddNetworks: []string{"203.0.114.0/24"},
		},
	}
	if err := SignAmendment(a2, priv, "ao-jdoe", time.Now()); err != nil {
		t.Fatal(err)
	}
	final, err := ApplyAmendment(mid, a2)
	if err != nil {
		t.Fatalf("apply 2: %v", err)
	}

	if len(final.AmendmentReceipts) != 2 {
		t.Fatalf("receipts = %d, want 2", len(final.AmendmentReceipts))
	}
	if final.AmendmentReceipts[0].BaseHash != baseHash {
		t.Errorf("receipt[0].BaseHash = %s, want %s",
			final.AmendmentReceipts[0].BaseHash, baseHash)
	}
	if final.AmendmentReceipts[1].BaseHash != midHash {
		t.Errorf("receipt[1].BaseHash = %s, want %s",
			final.AmendmentReceipts[1].BaseHash, midHash)
	}

	// VerifyReceiptChain accepts.
	if err := VerifyReceiptChain(final, baseHash, func(string) ([]byte, error) {
		return []byte{}, nil
	}); err != nil {
		t.Errorf("VerifyReceiptChain: %v", err)
	}
}

func TestVerifyReceiptChain_DetectsBrokenLink(t *testing.T) {
	base := fixtureBasePolicy(t)
	baseHash, _ := CanonicalSignetHash(base)
	a := &Amendment{
		SchemaVersion: SchemaVersion,
		AmendmentID:   "amd-broken",
		EngagementID:  base.EngagementID,
		BaseHash:      baseHash,
		Shape:         AmendmentExpansion,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Now(),
		Reason:        "test",
		Expansion: &ExpansionDiff{
			AddNetworks: []string{"203.0.115.0/24"},
		},
	}
	applied, _ := ApplyAmendment(base, a)
	// Tamper with the receipt's BaseHash.
	applied.AmendmentReceipts[0].BaseHash = "sha256:tampered"
	err := VerifyReceiptChain(applied, baseHash, func(string) ([]byte, error) {
		return []byte{}, nil
	})
	if err == nil {
		t.Fatal("expected chain-break detection")
	}
}
