package wrapper

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildFakeGowitness(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakegowitness.go")
	if err := os.WriteFile(src, []byte(fakeGowitnessSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakegowitness"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakegowitness: %v\n%s", err, out)
	}
	return bin
}

func TestGowitness_DescriptorFields(t *testing.T) {
	w := GowitnessWrapper{}
	if w.Name() != "gowitness" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T1" {
		t.Errorf("RiskTier: %s (we deliberately deviated from the plan's T0 — see wrapper doc)", w.RiskTier())
	}
	if w.Category() != "recon_active" {
		t.Errorf("Category: %s", w.Category())
	}
}

func TestGowitness_Validate_RequiresTarget(t *testing.T) {
	if err := (GowitnessWrapper{}).Validate(Invocation{}); err == nil {
		t.Error("expected error on empty target")
	}
}

func TestGowitness_NormalizeURL(t *testing.T) {
	cases := map[string]string{
		"https://example.com":           "https://example.com",
		"http://example.com":            "http://example.com",
		"example.com":                   "https://example.com",
		"  api.example.com   ":          "https://api.example.com",
	}
	for in, want := range cases {
		if got := normalizeURLForGowitness(in); got != want {
			t.Errorf("normalizeURLForGowitness(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGowitness_Execute_ProducesScreenshotFinding(t *testing.T) {
	bin := buildFakeGowitness(t)
	dir := t.TempDir()
	w := GowitnessWrapper{BinaryPath: bin}
	out, err := w.Execute(context.Background(), Invocation{
		EngagementID: "ENG",
		InvocationID: "inv-1",
		Target:       "example.com",
		EvidenceDir:  dir,
		Operator:     "user-jmorgan",
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(out.Findings) == 0 {
		t.Fatal("no findings")
	}
	if out.Findings[0].Kind != "screenshot" {
		t.Errorf("Kind = %s, want screenshot", out.Findings[0].Kind)
	}

	// ProducedArtifacts: one per screenshot, cleanup_method=delete,
	// required_for=[engagement_close].
	if len(out.ProducedArtifacts) == 0 {
		t.Fatal("no ProducedArtifacts")
	}
	pa := out.ProducedArtifacts[0]
	if pa.Kind != "screenshot" {
		t.Errorf("ProducedArtifact Kind = %s", pa.Kind)
	}
	if pa.CleanupMethod != "delete" {
		t.Errorf("CleanupMethod = %s, want delete", pa.CleanupMethod)
	}
	if len(pa.RequiredFor) == 0 || pa.RequiredFor[0] != "engagement_close" {
		t.Errorf("RequiredFor = %v, want [engagement_close]", pa.RequiredFor)
	}

	// Screenshot file should physically exist on disk.
	if _, err := os.Stat(pa.ScopeHandle); err != nil {
		t.Errorf("screenshot file missing: %v", err)
	}
	if !strings.HasSuffix(pa.ScopeHandle, ".png") {
		t.Errorf("ScopeHandle should be .png path, got %s", pa.ScopeHandle)
	}
}

func TestGowitness_RequiresEvidenceDir(t *testing.T) {
	w := GowitnessWrapper{BinaryPath: "no-binary-needed"}
	_, err := w.Execute(context.Background(), Invocation{
		Target: "example.com",
		// no EvidenceDir
	})
	if err == nil {
		t.Error("expected error when EvidenceDir is empty")
	}
}

const fakeGowitnessSource = `package main

import (
	"os"
	"path/filepath"
)

// 1x1 transparent PNG; sufficient for the wrapper's hash + manifest path.
var pngBytes = []byte{
	0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
	0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
	0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41,
	0x54, 0x78, 0x9C, 0x62, 0x00, 0x01, 0x00, 0x00,
	0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
	0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
	0x42, 0x60, 0x82,
}

func main() {
	for i, a := range os.Args {
		if a == "--screenshot-path" && i+1 < len(os.Args) {
			path := filepath.Join(os.Args[i+1], "example.com.png")
			_ = os.WriteFile(path, pngBytes, 0o644)
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`
