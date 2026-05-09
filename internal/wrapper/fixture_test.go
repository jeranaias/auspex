package wrapper

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
)

// FixtureProducerWrapper is a test-only wrapper that produces declared
// artifacts for verifying the cleanup auto-registration path. NOT
// intended for production use — synthetic and not in DefaultRegistry.
type FixtureProducerWrapper struct{}

func (FixtureProducerWrapper) Name() string                  { return "fixture_producer" }
func (FixtureProducerWrapper) Description() string           { return "test wrapper that produces declared artifacts" }
func (FixtureProducerWrapper) RiskTier() string              { return "T6" }
func (FixtureProducerWrapper) Category() string              { return "post_exploitation" }
func (FixtureProducerWrapper) BurnClass() string             { return "medium" }
func (FixtureProducerWrapper) SideEffectsDeclared() []string { return []string{"target_traffic", "implant_dropped"} }

func (FixtureProducerWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return fmt.Errorf("fixture_producer: target required")
	}
	return nil
}

func (FixtureProducerWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	return &Output{
		ExitCode:    0,
		Findings:    nil,
		SideEffects: []string{"target_traffic", "implant_dropped"},
		ProducedArtifacts: []ProducedArtifact{
			{
				Kind:                  "implant",
				ScopeHandle:           "host:" + inv.Target,
				CleanupMethod:         "sliver_implant_retire",
				VerificationPredicate: "implant_no_callback",
			},
			{
				Kind:                  "file",
				ScopeHandle:           "host:" + inv.Target,
				CleanupMethod:         "file_delete",
				VerificationPredicate: "file_absent",
			},
		},
	}, nil
}

func TestFixtureProducer_OutputContainsArtifacts(t *testing.T) {
	w := FixtureProducerWrapper{}
	out, err := w.Execute(context.Background(), Invocation{Target: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.ProducedArtifacts) != 2 {
		t.Errorf("ProducedArtifacts: got %d, want 2", len(out.ProducedArtifacts))
	}
	if out.ProducedArtifacts[0].Kind != "implant" {
		t.Errorf("first artifact Kind: got %s", out.ProducedArtifacts[0].Kind)
	}
	if out.ProducedArtifacts[1].ScopeHandle != "host:10.0.0.1" {
		t.Errorf("second artifact ScopeHandle: got %s", out.ProducedArtifacts[1].ScopeHandle)
	}
}

func TestFixtureProducer_RegistryIntegration(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(FixtureProducerWrapper{}); err != nil {
		t.Fatal(err)
	}
	w, ok := r.Get("fixture_producer")
	if !ok {
		t.Fatal("Get returned !ok")
	}
	if w.RiskTier() != "T6" {
		t.Errorf("RiskTier: got %s", w.RiskTier())
	}
}

// Sanity that the fixture writes evidence and integrates with the existing
// evidence bundle path despite producing artifacts.
func TestFixtureProducer_EvidenceBundleStillWorks(t *testing.T) {
	dir := t.TempDir()
	w := FixtureProducerWrapper{}
	inv := Invocation{
		EngagementID: "eng-test",
		InvocationID: "inv-1",
		Target:       "10.0.0.1",
		EvidenceDir:  filepath.Join(dir, "evidence"),
	}
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := WriteEvidence(inv.EvidenceDir, inv, out, "fixture_producer")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.BundleHash == "" {
		t.Error("BundleHash empty")
	}
}
