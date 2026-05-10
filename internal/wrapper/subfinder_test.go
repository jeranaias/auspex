package wrapper

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// buildFakeSubfinder compiles a tiny Go program that mimics
// subfinder's -oJ behaviour: prints a few JSON lines on stdout and
// exits 0.
func buildFakeSubfinder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakesubfinder.go")
	if err := os.WriteFile(src, []byte(fakeSubfinderSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakesubfinder"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakesubfinder: %v\n%s", err, out)
	}
	return bin
}

func TestSubfinder_DescriptorFields(t *testing.T) {
	w := SubfinderWrapper{}
	if w.Name() != "subfinder" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T0" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "recon_passive" {
		t.Errorf("Category: %s", w.Category())
	}
	if len(w.SideEffectsDeclared()) != 0 {
		t.Errorf("SideEffectsDeclared should be empty for passive wrapper, got %v",
			w.SideEffectsDeclared())
	}
}

func TestSubfinder_Validate_RejectsActiveAndBruteforce(t *testing.T) {
	for _, badFlag := range []string{"-active", "-bf"} {
		err := (SubfinderWrapper{}).Validate(Invocation{
			Target: "example.com",
			Params: map[string]any{"args": badFlag},
		})
		if err == nil {
			t.Errorf("%s: expected rejection", badFlag)
		}
	}
}

func TestSubfinder_Validate_AllowsCommonFlags(t *testing.T) {
	good := []string{
		"-silent -all",
		"-recursive -timeout 30",
		"-sources crtsh,virustotal",
	}
	for _, args := range good {
		err := (SubfinderWrapper{}).Validate(Invocation{
			Target: "example.com",
			Params: map[string]any{"args": args},
		})
		if err != nil {
			t.Errorf("validate %q: %v", args, err)
		}
	}
}

func TestSubfinder_Execute_HappyPath(t *testing.T) {
	bin := buildFakeSubfinder(t)
	dir := t.TempDir()
	w := SubfinderWrapper{BinaryPath: bin}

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
	for _, f := range out.Findings {
		if f.Kind != "subdomain" {
			t.Errorf("Kind = %s", f.Kind)
		}
	}
}

func TestSubfinder_ParseDeduplicatesHosts(t *testing.T) {
	// Same host from two sources collapses to one finding with
	// detail.sources = [src1, src2].
	data := []byte(`{"host":"api.example.com","input":"example.com","source":"crtsh"}` + "\n" +
		`{"host":"api.example.com","input":"example.com","source":"virustotal"}` + "\n" +
		`{"host":"www.example.com","input":"example.com","source":"crtsh"}` + "\n")
	got, err := parseSubfinderJSONL(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2 (dedup of api.example.com)", len(got))
	}
	for _, f := range got {
		if f.Asset == "api.example.com" {
			sources, _ := f.Detail["sources"].([]string)
			if len(sources) != 2 {
				t.Errorf("api.example.com: sources = %v, want 2 entries", sources)
			}
			return
		}
	}
	t.Error("api.example.com finding not present")
}

const fakeSubfinderSource = `package main

import (
	"fmt"
	"os"
)

func main() {
	// Detect -oJ in args (we always use it from the wrapper).
	for _, a := range os.Args {
		if a == "-oJ" {
			fmt.Println(` + "`{\"host\":\"api.example.com\",\"input\":\"example.com\",\"source\":\"crtsh\"}`" + `)
			fmt.Println(` + "`{\"host\":\"www.example.com\",\"input\":\"example.com\",\"source\":\"crtsh\"}`" + `)
			fmt.Println(` + "`{\"host\":\"mail.example.com\",\"input\":\"example.com\",\"source\":\"virustotal\"}`" + `)
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`
