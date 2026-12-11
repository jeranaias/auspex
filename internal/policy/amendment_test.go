package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func validExpansion(t *testing.T) *Amendment {
	t.Helper()
	return &Amendment{
		SchemaVersion: SchemaVersion,
		AmendmentID:   "amd-2026-0517-001",
		EngagementID:  "eng-2026-0517-acme",
		BaseHash:      "sha256:00000000",
		Shape:         AmendmentExpansion,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Date(2026, 5, 17, 10, 0, 0, 0, time.UTC),
		Reason:        "Customer added subnet 198.51.101.0/24 mid-engagement",
		Expansion: &ExpansionDiff{
			AddNetworks: []string{"198.51.101.0/24"},
		},
	}
}

func TestValidateAmendment_Happy(t *testing.T) {
	if err := ValidateAmendment(validExpansion(t)); err != nil {
		t.Fatalf("expected valid expansion to pass: %v", err)
	}
}

func TestValidateAmendment_MissingFields(t *testing.T) {
	cases := map[string]func(*Amendment){
		"no amendment_id":  func(a *Amendment) { a.AmendmentID = "" },
		"no engagement_id": func(a *Amendment) { a.EngagementID = "" },
		"no base_hash":     func(a *Amendment) { a.BaseHash = "" },
		"no reason":        func(a *Amendment) { a.Reason = "" },
		"no proposed_by":   func(a *Amendment) { a.ProposedBy = "" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			a := validExpansion(t)
			mut(a)
			if err := ValidateAmendment(a); !errors.Is(err, ErrAmendmentMissingFields) {
				t.Errorf("expected ErrAmendmentMissingFields, got %v", err)
			}
		})
	}
}

func TestValidateAmendment_ShapeAndDiffMustAgree(t *testing.T) {
	a := validExpansion(t)
	a.Shape = AmendmentContraction
	a.Contraction = nil // not populated, but we said "contraction"

	// Both Expansion (left over) and Contraction (declared shape) populated → MultipleDiffs
	if err := ValidateAmendment(a); !errors.Is(err, ErrAmendmentMultipleDiffs) && !errors.Is(err, ErrAmendmentMissingDiff) {
		t.Errorf("expected diff/shape mismatch error, got %v", err)
	}
}

func TestValidateAmendment_RequiresOneShapeDiff(t *testing.T) {
	a := validExpansion(t)
	a.Expansion = nil
	if err := ValidateAmendment(a); !errors.Is(err, ErrAmendmentMissingDiff) {
		t.Errorf("expected ErrAmendmentMissingDiff, got %v", err)
	}
}

func TestValidateAmendment_UnknownShape(t *testing.T) {
	a := validExpansion(t)
	a.Shape = "scope_double_speed_jet_assist"
	if err := ValidateAmendment(a); !errors.Is(err, ErrAmendmentInvalidShape) {
		t.Errorf("expected ErrAmendmentInvalidShape, got %v", err)
	}
}

func TestValidateAmendment_AuthorityRequiresPubkey(t *testing.T) {
	a := &Amendment{
		SchemaVersion: SchemaVersion,
		AmendmentID:   "amd-001",
		EngagementID:  "eng-x",
		BaseHash:      "sha256:abc",
		Shape:         AmendmentAuthority,
		ProposedBy:    "user-jmorgan",
		ProposedAt:    time.Now(),
		Reason:        "AO rotation",
		Authority: &AuthorityDiff{
			NewAuthorizingOfficialEmail: "new.ao@example.com",
			// NewPublicKey omitted on purpose
		},
	}
	if err := ValidateAmendment(a); !errors.Is(err, ErrAmendmentMissingFields) {
		t.Errorf("expected missing-pubkey error, got %v", err)
	}
}

func TestSignAndVerifyAmendment_RoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := validExpansion(t)
	if err := SignAmendment(a, priv, "ao-jdoe", time.Date(2026, 5, 17, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("SignAmendment: %v", err)
	}
	if a.Signature == "" {
		t.Fatal("Signature not populated")
	}
	if err := VerifyAmendmentSignature(a, pub); err != nil {
		t.Fatalf("VerifyAmendmentSignature: %v", err)
	}

	// Tamper with reason → verification fails.
	a.Reason = "tampered"
	if err := VerifyAmendmentSignature(a, pub); err == nil {
		t.Fatal("VerifyAmendmentSignature should fail after tamper")
	}
}

func TestVerifyAmendmentSignature_DifferentKeyFails(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	a := validExpansion(t)
	if err := SignAmendment(a, priv, "ao-jdoe", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAmendmentSignature(a, pub2); err == nil {
		t.Fatal("VerifyAmendmentSignature should fail with wrong public key")
	}
}

func TestAmendmentRequiresContractionFlow(t *testing.T) {
	if !AmendmentRequiresContractionFlow(AmendmentContraction) {
		t.Error("contraction must take the contraction flow")
	}
	for _, s := range []AmendmentShape{
		AmendmentExpansion, AmendmentReclassification, AmendmentROE, AmendmentAuthority,
	} {
		if AmendmentRequiresContractionFlow(s) {
			t.Errorf("shape %s should not require contraction flow", s)
		}
	}
}
