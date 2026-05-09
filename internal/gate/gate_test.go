package gate

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeranaias/auspex/internal/policy"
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

func writeSignedPolicy(t *testing.T, path string, sp *policy.SignetPolicy) {
	t.Helper()
	_, priv := fixedKeypair()
	if err := policy.Sign(sp, priv, policy.SignOptions{
		SignedBy: "user-jmorgan",
		SignedAt: time.Date(2026, 5, 8, 12, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(sp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func acmeSignetPolicy() *policy.SignetPolicy {
	return &policy.SignetPolicy{
		SchemaVersion: 1,
		EngagementID:  "eng-2026-0517-acme",
		Pipeline: []policy.SignetCheck{
			{Check: "OwnerResolutionCheck"},
			{
				Check: "OOSAddressCheck",
				Config: policy.OOSAddressCheckConfig{
					InScopeNetworks: []string{"198.51.100.0/24"},
					InScopeDomains:  []string{"acme.example/*"},
					OutOfScopeNetworks: []string{"10.0.0.0/8"},
					OutOfScopeDomains:  []string{"careers.acme.example"},
				},
			},
		},
	}
}

func TestGate_OpenAndEvaluate(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")

	sp := acmeSignetPolicy()
	writeSignedPolicy(t, policyPath, sp)

	pub, _ := fixedKeypair()
	g, err := Open(policyPath, pub)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// In-scope
	r := g.Evaluate(Request{Target: "198.51.100.42"})
	if r.Decision != DecisionAllow {
		t.Errorf("in-scope: got %+v", r)
	}

	// OOS
	r = g.Evaluate(Request{Target: "10.10.0.42"})
	if r.Decision != DecisionRefuse {
		t.Errorf("OOS: got %+v", r)
	}

	// Undeclared
	r = g.Evaluate(Request{Target: "8.8.8.8"})
	if r.Decision != DecisionRefuse {
		t.Errorf("undeclared: got %+v", r)
	}
}

func TestGate_UnsignedPolicyRefused(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")

	sp := acmeSignetPolicy()
	// Note: do NOT sign
	data, _ := yaml.Marshal(sp)
	_ = os.WriteFile(policyPath, data, 0o600)

	pub, _ := fixedKeypair()
	_, err := Open(policyPath, pub)
	if !errors.Is(err, ErrUnsignedPolicy) {
		t.Errorf("expected ErrUnsignedPolicy, got %v", err)
	}
}

func TestGate_TamperedPolicyRefused(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")

	sp := acmeSignetPolicy()
	writeSignedPolicy(t, policyPath, sp)

	// Tamper: change in_scope_networks after signing
	data, _ := os.ReadFile(policyPath)
	tampered := []byte{}
	for _, b := range data {
		tampered = append(tampered, b)
	}
	// Brute-force replace
	tamperedStr := string(tampered)
	for i := 0; i < len(tamperedStr); i++ {
		if tamperedStr[i:min(i+10, len(tamperedStr))] == "198.51.100" {
			out := tamperedStr[:i] + "198.52.000" + tamperedStr[i+10:]
			_ = os.WriteFile(policyPath, []byte(out), 0o600)
			break
		}
	}

	pub, _ := fixedKeypair()
	_, err := Open(policyPath, pub)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature on tamper, got %v", err)
	}
}

func TestGate_WrongKeyRefused(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")

	sp := acmeSignetPolicy()
	writeSignedPolicy(t, policyPath, sp)

	wrongPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Open(policyPath, wrongPub)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature with wrong key, got %v", err)
	}
}

func TestGate_CheckCount(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")

	sp := acmeSignetPolicy()
	writeSignedPolicy(t, policyPath, sp)

	pub, _ := fixedKeypair()
	g, err := Open(policyPath, pub)
	if err != nil {
		t.Fatal(err)
	}
	// Pipeline has OwnerResolutionCheck + OOSAddressCheck.
	// Gate v0.1 implements only OOSAddressCheck; OwnerResolutionCheck is skipped.
	if g.CheckCount() != 1 {
		t.Errorf("CheckCount: got %d, want 1 (only OOSAddressCheck implemented)", g.CheckCount())
	}
}

func TestGate_EngagementIDPopulated(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")

	sp := acmeSignetPolicy()
	writeSignedPolicy(t, policyPath, sp)

	pub, _ := fixedKeypair()
	g, err := Open(policyPath, pub)
	if err != nil {
		t.Fatal(err)
	}
	if g.EngagementID != "eng-2026-0517-acme" {
		t.Errorf("EngagementID: got %q", g.EngagementID)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
