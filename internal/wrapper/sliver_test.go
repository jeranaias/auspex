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

func buildFakeSliver(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakesliver.go")
	if err := os.WriteFile(src, []byte(fakeSliverSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakesliver"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakesliver: %v\n%s", err, out)
	}
	return bin
}

func TestSliver_DescriptorFields(t *testing.T) {
	w := SliverWrapper{}
	if w.Name() != "sliver" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T4" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "post_exploitation" {
		t.Errorf("Category: %s", w.Category())
	}
	if w.BurnClass() != "high" {
		t.Errorf("BurnClass: %s", w.BurnClass())
	}
}

func TestSliver_Validate_RejectsDebugAndEvasion(t *testing.T) {
	for _, badFlag := range []string{"--debug", "--evasion", "--skip-symbols", "--canary"} {
		err := (SliverWrapper{}).Validate(Invocation{
			Target: "1.2.3.4:443",
			Params: map[string]any{"args": badFlag},
		})
		if err == nil {
			t.Errorf("%s: expected rejection", badFlag)
		}
	}
}

func TestSliver_Validate_AllowsCommonFlags(t *testing.T) {
	good := []string{
		"--mtls 1.2.3.4:443",
		"--os linux --arch amd64",
		"--profile cobalt",
	}
	for _, args := range good {
		if err := (SliverWrapper{}).Validate(Invocation{
			Target: "1.2.3.4:443",
			Params: map[string]any{"args": args},
		}); err != nil {
			t.Errorf("validate %q: %v", args, err)
		}
	}
}

func TestSliver_Execute_GeneratesImplantWithCleanupObligations(t *testing.T) {
	bin := buildFakeSliver(t)
	dir := t.TempDir()
	w := SliverWrapper{BinaryPath: bin}
	out, err := w.Execute(context.Background(), Invocation{
		EngagementID: "ENG",
		InvocationID: "inv-implant-1",
		Target:       "10.0.0.5:443",
		EvidenceDir:  dir,
		Operator:     "user-jmorgan",
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(out.Findings) == 0 {
		t.Fatal("no findings")
	}
	if out.Findings[0].Kind != "implant_generated" {
		t.Errorf("Kind = %s", out.Findings[0].Kind)
	}

	// Two ProducedArtifacts: the local binary file (delete) and the
	// deployed-implant session (implant_retire).
	if len(out.ProducedArtifacts) != 2 {
		t.Fatalf("ProducedArtifacts = %d, want 2", len(out.ProducedArtifacts))
	}

	var sawBinary, sawSession bool
	for _, pa := range out.ProducedArtifacts {
		switch pa.Kind {
		case "implant_binary":
			sawBinary = true
			if pa.CleanupMethod != "delete" {
				t.Errorf("binary CleanupMethod = %s, want delete", pa.CleanupMethod)
			}
			if pa.VerificationPredicate != "implant_file_absent" {
				t.Errorf("binary predicate = %s", pa.VerificationPredicate)
			}
		case "implant_session":
			sawSession = true
			if pa.CleanupMethod != "implant_retire" {
				t.Errorf("session CleanupMethod = %s, want implant_retire", pa.CleanupMethod)
			}
			if pa.VerificationPredicate != "implant_no_callback" {
				t.Errorf("session predicate = %s, want implant_no_callback", pa.VerificationPredicate)
			}
		}
	}
	if !sawBinary || !sawSession {
		t.Errorf("missing artifact kind: binary=%v session=%v", sawBinary, sawSession)
	}

	// Implant file physically present.
	binPath := out.Findings[0].Detail["implant_path"].(string)
	if _, err := os.Stat(binPath); err != nil {
		t.Errorf("implant file missing: %v", err)
	}
	// Hash populated.
	if hash, _ := out.Findings[0].Detail["implant_hash"].(string); !strings.HasPrefix(hash, "sha256:") {
		t.Errorf("implant_hash = %v", hash)
	}
}

func TestSliver_RequiresEvidenceDir(t *testing.T) {
	w := SliverWrapper{BinaryPath: "no-binary"}
	_, err := w.Execute(context.Background(), Invocation{
		Target: "1.2.3.4:443",
	})
	if err == nil {
		t.Error("expected error when EvidenceDir is empty")
	}
}

const fakeSliverSource = `package main

import (
	"os"
)

// Fake sliver client: when "generate --save <path>" is in args,
// write a placeholder implant file and exit 0.
func main() {
	for i, a := range os.Args {
		if a == "--save" && i+1 < len(os.Args) {
			content := []byte("FAKE_SLIVER_IMPLANT_BINARY_PLACEHOLDER\n")
			_ = os.WriteFile(os.Args[i+1], content, 0o755)
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`
