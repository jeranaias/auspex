package wrapper

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func buildFakeNuclei(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakenuclei.go")
	if err := os.WriteFile(src, []byte(fakeNucleiSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakenuclei"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakenuclei: %v\n%s", err, out)
	}
	return bin
}

func TestNuclei_DescriptorFields(t *testing.T) {
	w := NucleiWrapper{}
	if w.Name() != "nuclei" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T2" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "vuln_scan" {
		t.Errorf("Category: %s", w.Category())
	}
	if w.BurnClass() != "medium" {
		t.Errorf("BurnClass: %s", w.BurnClass())
	}
}

func TestNuclei_Validate_RejectsCodeAndUpdate(t *testing.T) {
	for _, badFlag := range []string{"-ut", "-ic", "-code"} {
		err := (NucleiWrapper{}).Validate(Invocation{
			Target: "https://x",
			Params: map[string]any{"args": badFlag},
		})
		if err == nil {
			t.Errorf("%s: expected rejection", badFlag)
		}
	}
}

func TestNuclei_Validate_TemplateAllowlistEnforced(t *testing.T) {
	w := NucleiWrapper{}
	err := w.Validate(Invocation{
		Target: "https://x",
		Params: map[string]any{
			"templates": []any{"cves/2024/CVE-2024-12345.yaml"},
		},
	})
	if err != nil {
		t.Errorf("expected cves/* to be allowlisted, got %v", err)
	}
	err = w.Validate(Invocation{
		Target: "https://x",
		Params: map[string]any{
			"templates": []any{"shell-injection-bypass"},
		},
	})
	if err == nil {
		t.Error("expected disallowed template category to be rejected")
	}
}

func TestNuclei_Execute_HappyPath(t *testing.T) {
	bin := buildFakeNuclei(t)
	dir := t.TempDir()
	w := NucleiWrapper{BinaryPath: bin}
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
		t.Fatal("no findings parsed")
	}
	for _, f := range out.Findings {
		if f.Kind != "nuclei_match" {
			t.Errorf("Kind = %s, want nuclei_match", f.Kind)
		}
		// Severity normalised to one of the auspex labels.
		switch f.Severity {
		case "critical", "high", "medium", "low", "info":
			// OK
		default:
			t.Errorf("Severity = %s (not normalised)", f.Severity)
		}
	}
}

func TestNuclei_NormalizeURL(t *testing.T) {
	cases := map[string]string{
		"example.com":             "https://example.com",
		"https://example.com":     "https://example.com",
		"http://example.com:8080": "http://example.com:8080",
	}
	for in, want := range cases {
		if got := normalizeURLForNuclei(in); got != want {
			t.Errorf("normalizeURLForNuclei(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNuclei_SeverityNormalization(t *testing.T) {
	cases := map[string]string{
		"CRITICAL": "critical",
		"high":     "high",
		"Medium":   "medium",
		"low":      "low",
		"info":     "info",
		"":         "info",
		"unknown":  "info",
	}
	for in, want := range cases {
		if got := severityFromNuclei(in); got != want {
			t.Errorf("severityFromNuclei(%q) = %q, want %q", in, got, want)
		}
	}
}

const fakeNucleiSource = `package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	// Detect whether -jsonl is in args (we always pass it from the wrapper).
	hasJSONL := false
	for _, a := range os.Args {
		if a == "-jsonl" {
			hasJSONL = true
		}
	}
	if !hasJSONL {
		os.Exit(2)
	}
	// Print three sample nuclei JSONL lines.
	lines := []string{
		` + "`{\"template-id\":\"CVE-2024-12345\",\"type\":\"http\",\"host\":\"example.com\",\"matched-at\":\"https://example.com/admin\",\"info\":{\"name\":\"Demo CVE\",\"description\":\"Synthetic test\",\"severity\":\"high\",\"tags\":[\"cve\",\"http\"]}}`" + `,
		` + "`{\"template-id\":\"exposure-config\",\"type\":\"http\",\"host\":\"example.com\",\"matched-at\":\"https://example.com/.env\",\"info\":{\"name\":\".env exposure\",\"description\":\"\",\"severity\":\"medium\",\"tags\":[\"exposure\"]}}`" + `,
		` + "`{\"template-id\":\"http-tech\",\"type\":\"http\",\"host\":\"example.com\",\"matched-at\":\"https://example.com\",\"info\":{\"name\":\"nginx detected\",\"severity\":\"info\",\"tags\":[\"tech\"]}}`" + `,
	}
	fmt.Println(strings.Join(lines, "\n"))
	os.Exit(0)
}
`
