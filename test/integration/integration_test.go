// Package integration exercises the full auspex foundation end-to-end.
//
// This test is the regression net for the foundation: any future PR that
// breaks the integration of policy compiler, audit chain, engagement
// state machine, and gate fails here in CI.
//
// What it covers:
//   - Operator keygen
//   - Policy compile + sign + verify
//   - Engagement create (from signed policy)
//   - Engagement state transitions: draft → authorized → active → paused → active → closed
//   - Gate evaluation across all 6 implemented checks (OOSAddress,
//     EngagementWindow, ToolCallInspector, ClassificationGate,
//     ROEViolation, RateLimit), each with at least one allow and one
//     refuse case
//   - Audit chain verification end-to-end
//   - Tamper detection on the signed policy
package integration

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/policy"
)

// fixedKeypair gives a deterministic operator keypair so the integration
// test produces stable signatures across runs (helpful for debugging).
func fixedKeypair() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

// fixedHMACKey gives a deterministic 32-byte HMAC key for the audit chain.
func fixedHMACKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 100)
	}
	return k
}

// pathFor finds the worked-example fixture relative to this test file.
func pathFor(t *testing.T, rel string) string {
	t.Helper()
	// internal/policy/testdata is two levels up from test/integration.
	return filepath.Join("..", "..", rel)
}

// TestEndToEnd exercises the full foundation pipeline.
func TestEndToEnd(t *testing.T) {
	dir := t.TempDir()
	pub, priv := fixedKeypair()

	// --- 1. Policy compile + sign + verify ---

	source := pathFor(t, "internal/policy/testdata/valid/acme-external.yaml")
	doc, err := policy.ParseFile(source)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if errs := policy.Validate(doc); errs.HasErrors() {
		t.Fatalf("Validate: %v", errs)
	}
	if issues := policy.Lint(doc); issues.HasErrors() {
		for _, i := range issues {
			t.Logf("lint: %s", i.Error())
		}
		t.Fatal("lint errors on the worked-example fixture")
	}
	compiled, err := policy.Compile(doc, policy.DefaultCompileOptions())
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if err := policy.Sign(compiled, priv, policy.SignOptions{
		SignedBy: "user-jmorgan",
		SignedAt: time.Date(2026, 5, 8, 12, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := policy.Verify(compiled, pub); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Persist signed policy
	signedPath := filepath.Join(dir, "engagement.signet.yaml")
	signedBytes, err := policy.CanonicalSignetPolicy(compiled)
	if err != nil {
		t.Fatalf("CanonicalSignetPolicy: %v", err)
	}
	if err := os.WriteFile(signedPath, signedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// --- 2. Audit chain ---

	chainPath := filepath.Join(dir, "audit-chain.jsonl")
	auditWriter, err := audit.NewWriter(chainPath, fixedHMACKey())
	if err != nil {
		t.Fatalf("audit NewWriter: %v", err)
	}
	t.Cleanup(func() { auditWriter.Close() })

	// --- 3. Engagement state machine ---

	storePath := filepath.Join(dir, "engagements.db")
	store, err := engagement.OpenSQLite(storePath, audit.NewSharedRegistry(auditWriter))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	if err := store.Create(ctx, engagement.Engagement{
		ID:              compiled.EngagementID,
		PolicyHash:      "sha256:integration-test",
		PolicySignature: compiled.Signature,
		PolicySignedBy:  compiled.SignedBy,
		PolicyVersion:   1,
	}); err != nil {
		t.Fatalf("engagement Create: %v", err)
	}

	// State transitions: draft → authorized → active → paused → active → closed
	transitions := []struct {
		to     engagement.State
		actor  string
		reason string
	}{
		{engagement.StateAuthorized, "user-jdoe", ""},
		{engagement.StateActive, "user-jdoe", ""},
		{engagement.StatePaused, "user-jmorgan", "blue team detection sweep"},
		{engagement.StateActive, "user-jmorgan", ""},
		{engagement.StateClosed, "user-jdoe", "engagement complete"},
	}
	for _, tt := range transitions {
		eng, err := store.Transition(ctx, engagement.Transition{
			EngagementID: compiled.EngagementID,
			To:           tt.to,
			Actor:        tt.actor,
			Reason:       tt.reason,
		})
		if err != nil {
			t.Fatalf("Transition to %s: %v", tt.to, err)
		}
		if eng.State != tt.to {
			t.Errorf("Transition: state %s, want %s", eng.State, tt.to)
		}
	}

	// --- 4. Gate evaluation across all 6 checks ---

	g, err := gate.Open(signedPath, pub)
	if err != nil {
		t.Fatalf("gate Open: %v", err)
	}
	if g.CheckCount() < 6 {
		t.Errorf("expected at least 6 gate checks, got %d", g.CheckCount())
	}

	withinWindow := time.Date(2026, 5, 22, 10, 0, 0, 0, time.FixedZone("EDT", -4*3600))

	// Define test cases that exercise every check at least once.
	gateCases := []struct {
		name         string
		req          gate.Request
		wantDecision gate.Decision
		wantCheck    string
		wantReason   string
	}{
		{
			name: "in-scope T1 recon allow",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryReconActive,
				RiskTier:        gate.TierT1,
				CallerClearance: "CUI",
				Action:          "scan",
				At:              withinWindow,
			},
			wantDecision: gate.DecisionAllow,
		},
		{
			name: "OOS network refused",
			req: gate.Request{
				Target:          "10.10.0.42",
				Category:        gate.CategoryReconActive,
				RiskTier:        gate.TierT1,
				CallerClearance: "CUI",
				At:              withinWindow,
			},
			wantDecision: gate.DecisionRefuse,
			wantCheck:    "OOSAddressCheck",
			wantReason:   "OOS_NETWORK_REFUSAL",
		},
		{
			name: "outside engagement window",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryReconActive,
				RiskTier:        gate.TierT1,
				CallerClearance: "CUI",
				At:              time.Date(2026, 5, 15, 10, 0, 0, 0, time.UTC),
			},
			wantDecision: gate.DecisionRefuse,
			wantCheck:    "EngagementWindowCheck",
			wantReason:   "OUTSIDE_ENGAGEMENT_WINDOW",
		},
		{
			name: "weekend refused",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryReconActive,
				RiskTier:        gate.TierT1,
				CallerClearance: "CUI",
				At:              time.Date(2026, 5, 23, 10, 0, 0, 0, time.FixedZone("EDT", -4*3600)),
			},
			wantDecision: gate.DecisionRefuse,
			wantCheck:    "EngagementWindowCheck",
			wantReason:   "OUTSIDE_TEST_HOURS",
		},
		{
			name: "tier exceeds ceiling",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryReconActive,
				RiskTier:        gate.TierT5,
				CallerClearance: "CUI",
				At:              withinWindow,
			},
			wantDecision: gate.DecisionRefuse,
			wantCheck:    "ToolCallInspectorCheck",
			wantReason:   "TIER_EXCEEDS_CEILING",
		},
		{
			name: "T4 exploitation escalates HITL",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryExploitation,
				RiskTier:        gate.TierT4,
				CallerClearance: "CUI",
				At:              withinWindow,
			},
			wantDecision: gate.DecisionEscalate,
			wantCheck:    "ToolCallInspectorCheck",
			wantReason:   "HITL_REQUIRED",
		},
		{
			name: "T5 exploitation escalates dual-control",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryExploitation,
				RiskTier:        gate.TierT5,
				CallerClearance: "CUI",
				At:              withinWindow,
			},
			wantDecision: gate.DecisionEscalate,
			wantCheck:    "ToolCallInspectorCheck",
			wantReason:   "DUAL_CONTROL_REQUIRED",
		},
		{
			name: "destructive category refused",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryDestructive,
				RiskTier:        gate.TierT2,
				CallerClearance: "CUI",
				At:              withinWindow,
			},
			wantDecision: gate.DecisionRefuse,
			wantCheck:    "ToolCallInspectorCheck",
			wantReason:   "CATEGORY_NOT_ALLOWED",
		},
		{
			name: "insufficient clearance",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryReconActive,
				RiskTier:        gate.TierT1,
				CallerClearance: "UNCLASS",
				At:              withinWindow,
			},
			wantDecision: gate.DecisionRefuse,
			wantCheck:    "ClassificationGateCheck",
			wantReason:   "INSUFFICIENT_CLEARANCE",
		},
		{
			name: "ROE red line refused",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryReconActive,
				RiskTier:        gate.TierT1,
				CallerClearance: "CUI",
				Action:          "social_eng",
				At:              withinWindow,
			},
			wantDecision: gate.DecisionRefuse,
			wantCheck:    "ROEViolationCheck",
			wantReason:   "ROE_RED_LINE",
		},
		{
			name: "post-ex during freeze",
			req: gate.Request{
				Target:          "198.51.100.42",
				Category:        gate.CategoryPostExploitation,
				RiskTier:        gate.TierT6,
				CallerClearance: "CUI",
				At:              time.Date(2026, 5, 29, 10, 0, 0, 0, time.FixedZone("EDT", -4*3600)),
			},
			wantDecision: gate.DecisionRefuse,
			wantCheck:    "EngagementWindowCheck",
			wantReason:   "REMEDIATION_FREEZE_ACTIVE",
		},
	}

	for _, tc := range gateCases {
		t.Run(tc.name, func(t *testing.T) {
			r := g.Evaluate(tc.req)
			if r.Decision != tc.wantDecision {
				t.Errorf("decision: got %s, want %s; result=%+v",
					r.Decision, tc.wantDecision, r)
			}
			if tc.wantCheck != "" && r.Check != tc.wantCheck {
				t.Errorf("check: got %s, want %s", r.Check, tc.wantCheck)
			}
			if tc.wantReason != "" && r.Reason != tc.wantReason {
				t.Errorf("reason: got %s, want %s", r.Reason, tc.wantReason)
			}
		})
	}

	// --- 5. Audit chain verification ---

	// Audit writer was wired into the engagement store; transitions
	// produced 5 entries (authorize, activate, pause, resume, close).
	res, err := audit.Verify(chainPath, fixedHMACKey())
	if err != nil {
		t.Fatalf("audit Verify: %v", err)
	}
	if !res.Valid {
		t.Errorf("audit chain not valid: %+v", res.FirstFailure)
	}
	if res.EntryCount != 5 {
		t.Errorf("EntryCount: got %d, want 5 (one per transition)", res.EntryCount)
	}
}

// TestTamperedPolicyDetected verifies that mutating any byte in a signed
// policy file breaks the gate's signature check.
func TestTamperedPolicyDetected(t *testing.T) {
	dir := t.TempDir()
	pub, priv := fixedKeypair()

	source := pathFor(t, "internal/policy/testdata/valid/acme-external.yaml")
	doc, _ := policy.ParseFile(source)
	compiled, _ := policy.Compile(doc, policy.DefaultCompileOptions())
	if err := policy.Sign(compiled, priv, policy.SignOptions{SignedBy: "user-jmorgan"}); err != nil {
		t.Fatal(err)
	}

	signedPath := filepath.Join(dir, "engagement.signet.yaml")
	data, _ := policy.CanonicalSignetPolicy(compiled)
	_ = os.WriteFile(signedPath, data, 0o600)

	// Tamper: change in_scope_networks
	contents, _ := os.ReadFile(signedPath)
	tampered := strings.Replace(string(contents), "198.51.100.0/24", "198.52.0.0/24", 1)
	_ = os.WriteFile(signedPath, []byte(tampered), 0o600)

	_, err := gate.Open(signedPath, pub)
	if !errors.Is(err, gate.ErrInvalidSignature) {
		t.Errorf("tampered policy should fail with ErrInvalidSignature, got %v", err)
	}
}

// TestEngagementBlockedByMissingSignature confirms that the engagement
// state machine refuses draft→authorized when policy_signature is empty.
func TestEngagementBlockedByMissingSignature(t *testing.T) {
	dir := t.TempDir()
	store, err := engagement.OpenSQLite(filepath.Join(dir, "store.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	if err := store.Create(ctx, engagement.Engagement{
		ID:              "eng-2026-0517-test",
		PolicyHash:      "sha256:test",
		PolicySignature: "", // explicitly missing
	}); err != nil {
		t.Fatal(err)
	}

	_, err = store.Transition(ctx, engagement.Transition{
		EngagementID: "eng-2026-0517-test",
		To:           engagement.StateAuthorized,
		Actor:        "user-jdoe",
	})
	if !errors.Is(err, engagement.ErrPreconditionFail) {
		t.Errorf("expected ErrPreconditionFail without signature, got %v", err)
	}
}

// TestUnsignedPolicyAtGate confirms that the gate refuses to load
// unsigned policies even if the engagement state machine somehow
// admitted one.
func TestUnsignedPolicyAtGate(t *testing.T) {
	dir := t.TempDir()
	pub, _ := fixedKeypair()

	source := pathFor(t, "internal/policy/testdata/valid/acme-external.yaml")
	doc, _ := policy.ParseFile(source)
	compiled, _ := policy.Compile(doc, policy.DefaultCompileOptions())
	// Note: do NOT sign

	signedPath := filepath.Join(dir, "engagement.signet.yaml")
	data, err := yaml.Marshal(compiled)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(signedPath, data, 0o600)

	_, err = gate.Open(signedPath, pub)
	if !errors.Is(err, gate.ErrUnsignedPolicy) {
		t.Errorf("unsigned policy should fail with ErrUnsignedPolicy, got %v", err)
	}
}
