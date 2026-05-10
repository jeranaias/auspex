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

func buildFakeFfuf(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakeffuf.go")
	if err := os.WriteFile(src, []byte(fakeFfufSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakeffuf"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakeffuf: %v\n%s", err, out)
	}
	return bin
}

func TestFfuf_DescriptorFields(t *testing.T) {
	w := FfufWrapper{}
	if w.Name() != "ffuf" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T2" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "vuln_scan" {
		t.Errorf("Category: %s", w.Category())
	}
}

func TestFfuf_Validate_FUZZRequired(t *testing.T) {
	if err := (FfufWrapper{}).Validate(Invocation{Target: "https://example.com/admin"}); err == nil {
		t.Error("expected error when target lacks FUZZ keyword")
	}
}

func TestFfuf_Validate_RejectsForbiddenFlags(t *testing.T) {
	for _, badFlag := range []string{"-x", "-recursion", "-ic"} {
		err := (FfufWrapper{}).Validate(Invocation{
			Target: "https://example.com/FUZZ",
			Params: map[string]any{"args": badFlag + " value"},
		})
		if err == nil {
			t.Errorf("%s: expected rejection", badFlag)
		}
	}
}

func TestFfuf_Validate_RejectsForbiddenMethod(t *testing.T) {
	err := (FfufWrapper{}).Validate(Invocation{
		Target: "https://example.com/FUZZ",
		Params: map[string]any{"args": "-X CONNECT"},
	})
	if err == nil {
		t.Error("expected rejection of -X CONNECT")
	}
}

func TestFfuf_Validate_AllowsCommonFlags(t *testing.T) {
	good := []string{
		"-mc 200,301,403 -t 10",
		"-mc 200 -X GET",
		"-mc 200 -fs 0",
	}
	for _, args := range good {
		err := (FfufWrapper{}).Validate(Invocation{
			Target: "https://example.com/FUZZ",
			Params: map[string]any{"args": args},
		})
		if err != nil {
			t.Errorf("validate %q: %v", args, err)
		}
	}
}

func TestFfuf_Validate_WordlistMustBeUnderAllowedDir(t *testing.T) {
	allowed := t.TempDir()
	wordlist := filepath.Join(allowed, "common.txt")
	if err := os.WriteFile(wordlist, []byte("admin\nlogin\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	w := FfufWrapper{AllowedWordlistDirs: []string{allowed}}

	// In-policy wordlist passes.
	if err := w.Validate(Invocation{
		Target: "https://example.com/FUZZ",
		Params: map[string]any{"args": "-w " + wordlist + ":FUZZ"},
	}); err != nil {
		t.Errorf("allowed wordlist: %v", err)
	}

	// Out-of-policy wordlist refused.
	bad := filepath.Join(t.TempDir(), "evil.txt")
	_ = os.WriteFile(bad, []byte("x"), 0o600)
	if err := w.Validate(Invocation{
		Target: "https://example.com/FUZZ",
		Params: map[string]any{"args": "-w " + bad + ":FUZZ"},
	}); err == nil {
		t.Error("expected refusal for wordlist outside allowed dirs")
	}
}

func TestFfuf_ClampRate(t *testing.T) {
	got := clampFfufRate([]string{"-rate", "1000"}, 50)
	if got[1] != "50" {
		t.Errorf("clampFfufRate did not cap: %v", got)
	}
	got = clampFfufRate([]string{"-rate", "10"}, 50)
	if got[1] != "10" {
		t.Errorf("clampFfufRate over-capped: %v", got)
	}
}

func TestFfuf_Execute_HappyPath(t *testing.T) {
	bin := buildFakeFfuf(t)
	dir := t.TempDir()
	w := FfufWrapper{BinaryPath: bin}
	out, err := w.Execute(context.Background(), Invocation{
		EngagementID: "ENG",
		InvocationID: "inv-1",
		Target:       "https://example.com/FUZZ",
		EvidenceDir:  dir,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(out.Findings) == 0 {
		t.Fatal("no findings parsed")
	}
	for _, f := range out.Findings {
		if f.Kind != "http_match" {
			t.Errorf("Kind = %s", f.Kind)
		}
		if !strings.HasPrefix(f.Asset, "https://example.com/") {
			t.Errorf("Asset prefix wrong: %s", f.Asset)
		}
	}
}

const fakeFfufSource = `package main

import "os"

const fixture = ` + "`" + `{"results":[
{"url":"https://example.com/admin","status":200,"length":1234,"words":120,"lines":40,"input":{"FUZZ":"admin"}},
{"url":"https://example.com/login","status":200,"length":888,"words":80,"lines":30,"input":{"FUZZ":"login"}},
{"url":"https://example.com/.env","status":403,"length":21,"words":2,"lines":1,"input":{"FUZZ":".env"}}
]}` + "`" + `

func main() {
	for i, a := range os.Args {
		if a == "-o" && i+1 < len(os.Args) {
			_ = os.WriteFile(os.Args[i+1], []byte(fixture), 0o644)
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`
