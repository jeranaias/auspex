package wrapper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSynthetic_DeterministicOutput(t *testing.T) {
	w := SyntheticReconWrapper{}
	ctx := context.Background()

	out1, err := w.Execute(ctx, Invocation{
		EngagementID: "eng-test",
		InvocationID: "inv-1",
		Target:       "acme.example",
	})
	if err != nil {
		t.Fatal(err)
	}

	out2, err := w.Execute(ctx, Invocation{
		EngagementID: "eng-test",
		InvocationID: "inv-2", // different invocation, same target
		Target:       "acme.example",
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(out1.Findings) != len(out2.Findings) {
		t.Errorf("finding count differs across runs: %d vs %d",
			len(out1.Findings), len(out2.Findings))
	}
	for i := range out1.Findings {
		if out1.Findings[i].Asset != out2.Findings[i].Asset {
			t.Errorf("finding %d Asset diverges: %q vs %q",
				i, out1.Findings[i].Asset, out2.Findings[i].Asset)
		}
		if out1.Findings[i].Title != out2.Findings[i].Title {
			t.Errorf("finding %d Title diverges", i)
		}
	}
}

func TestSynthetic_DifferentTargetsDifferentOutput(t *testing.T) {
	w := SyntheticReconWrapper{}
	ctx := context.Background()

	out1, _ := w.Execute(ctx, Invocation{Target: "acme.example"})
	out2, _ := w.Execute(ctx, Invocation{Target: "different.example"})

	// Both have same number of finding kinds, but the version/cert details differ
	if len(out1.Findings) != len(out2.Findings) {
		t.Fatalf("finding count differs: %d vs %d", len(out1.Findings), len(out2.Findings))
	}
	differences := 0
	for i := range out1.Findings {
		v1 := out1.Findings[i].Detail
		v2 := out2.Findings[i].Detail
		if v1["server_hash"] != nil && v1["server_hash"] != v2["server_hash"] {
			differences++
		}
		if v1["cert_fingerprint"] != nil && v1["cert_fingerprint"] != v2["cert_fingerprint"] {
			differences++
		}
	}
	if differences == 0 {
		t.Error("expected different details for different targets; got identical")
	}
}

func TestSynthetic_Validate(t *testing.T) {
	w := SyntheticReconWrapper{}
	if err := w.Validate(Invocation{Target: ""}); err == nil {
		t.Error("expected validation error on empty target")
	}
	if err := w.Validate(Invocation{Target: "x"}); err != nil {
		t.Errorf("validation should pass with target: %v", err)
	}
}

func TestSynthetic_DescriptorFields(t *testing.T) {
	w := SyntheticReconWrapper{}
	if w.Name() == "" {
		t.Error("Name empty")
	}
	if w.RiskTier() != "T0" {
		t.Errorf("RiskTier: got %s, want T0", w.RiskTier())
	}
	if w.Category() != "recon_passive" {
		t.Errorf("Category: got %s, want recon_passive", w.Category())
	}
	if w.BurnClass() != "low" {
		t.Errorf("BurnClass: got %s, want low", w.BurnClass())
	}
}

func TestSynthetic_WritesEvidenceFiles(t *testing.T) {
	dir := t.TempDir()
	w := SyntheticReconWrapper{}
	_, err := w.Execute(context.Background(), Invocation{
		EngagementID: "eng-test",
		Target:       "acme.example",
		EvidenceDir:  dir,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"findings.yaml", "stdout.log", "stderr.log"} {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("expected %s to exist: %v", name, err)
			continue
		}
		if name == "findings.yaml" && info.Size() == 0 {
			t.Errorf("findings.yaml is empty")
		}
	}

	// stdout.log should reference the target
	data, _ := os.ReadFile(filepath.Join(dir, "stdout.log"))
	if !strings.Contains(string(data), "acme.example") {
		t.Errorf("stdout.log should reference target: %s", data)
	}
}

func TestRegistry_RegisterAndGet(t *testing.T) {
	r := NewRegistry()
	w := SyntheticReconWrapper{}
	if err := r.Register(w); err != nil {
		t.Fatal(err)
	}
	got, ok := r.Get(w.Name())
	if !ok {
		t.Fatalf("Get returned !ok")
	}
	if got.Name() != w.Name() {
		t.Errorf("name mismatch")
	}
}

func TestRegistry_DuplicateRegisterRefused(t *testing.T) {
	r := NewRegistry()
	r.Register(SyntheticReconWrapper{})
	err := r.Register(SyntheticReconWrapper{})
	if err == nil {
		t.Error("expected duplicate registration to fail")
	}
}

func TestRegistry_List(t *testing.T) {
	r := NewRegistry()
	r.Register(SyntheticReconWrapper{})
	descriptors := r.List()
	if len(descriptors) != 1 {
		t.Fatalf("List: got %d, want 1", len(descriptors))
	}
	if descriptors[0].RiskTier != "T0" {
		t.Errorf("Descriptor RiskTier: got %s", descriptors[0].RiskTier)
	}
}
