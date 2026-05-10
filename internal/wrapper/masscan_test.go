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

// buildFakeMasscan compiles a tiny Go program that mimics masscan's
// -oJ behavior. The fake writes a fixture JSON to whatever path -oJ
// names, then exits 0.
func buildFakeMasscan(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakemasscan.go")
	if err := os.WriteFile(src, []byte(fakeMasscanSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakemasscan"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakemasscan: %v\n%s", err, out)
	}
	return bin
}

func TestMasscan_DescriptorFields(t *testing.T) {
	w := MasscanWrapper{}
	if w.Name() != "masscan" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T1" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "recon_active" {
		t.Errorf("Category: %s", w.Category())
	}
}

func TestMasscan_Validate_AllowlistRejectsBanners(t *testing.T) {
	for _, badFlag := range []string{"--banners", "--source-port", "-e"} {
		err := (MasscanWrapper{}).Validate(Invocation{
			Target: "x",
			Params: map[string]any{"args": badFlag + " value"},
		})
		if err == nil {
			t.Errorf("%s: expected rejection", badFlag)
		}
	}
}

func TestMasscan_Validate_AllowsConfiguredSubset(t *testing.T) {
	good := []string{
		"-p 80,443 --rate 500",
		"--top-ports 100 --rate 300",
		"-p 1-100 --max-rate 100",
	}
	for _, args := range good {
		err := (MasscanWrapper{}).Validate(Invocation{
			Target: "x",
			Params: map[string]any{"args": args},
		})
		if err != nil {
			t.Errorf("validate %q: %v", args, err)
		}
	}
}

func TestMasscan_ClampRate(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		cap  int
		want []string
	}{
		{
			name: "above-cap rate clamped",
			in:   []string{"-p", "80", "--rate", "1000000"},
			cap:  1000,
			want: []string{"-p", "80", "--rate", "1000"},
		},
		{
			name: "below-cap rate left alone",
			in:   []string{"--rate", "200"},
			cap:  1000,
			want: []string{"--rate", "200"},
		},
		{
			name: "max-rate variant clamped",
			in:   []string{"--max-rate", "50000"},
			cap:  500,
			want: []string{"--max-rate", "500"},
		},
		{
			name: "no rate flag passes through",
			in:   []string{"-p", "80,443"},
			cap:  1000,
			want: []string{"-p", "80,443"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := clampMasscanRate(tc.in, tc.cap)
			if strings.Join(got, " ") != strings.Join(tc.want, " ") {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMasscan_Execute_HappyPath(t *testing.T) {
	bin := buildFakeMasscan(t)
	dir := t.TempDir()
	w := MasscanWrapper{BinaryPath: bin}

	out, err := w.Execute(context.Background(), Invocation{
		EngagementID: "ENG",
		InvocationID: "inv-1",
		Target:       "198.51.100.42",
		EvidenceDir:  dir,
		Operator:     "user-jmorgan",
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(out.Findings) == 0 {
		t.Fatal("no findings parsed")
	}
	// The fake reports two open ports.
	if len(out.Findings) != 2 {
		t.Errorf("findings = %d, want 2", len(out.Findings))
	}

	for _, f := range out.Findings {
		if f.Kind != "open_port" {
			t.Errorf("Kind = %s", f.Kind)
		}
		if !strings.HasPrefix(f.Asset, "198.51.100.42:") {
			t.Errorf("Asset prefix wrong: %s", f.Asset)
		}
	}
}

func TestMasscan_ParseJSON_HandlesArrayAndLineFallback(t *testing.T) {
	// Standard array form.
	jsonArr := []byte(`[
		{"ip":"10.0.0.5","timestamp":"1716139271","ports":[{"port":80,"proto":"tcp","status":"open","reason":"syn-ack","ttl":64}]},
		{"ip":"10.0.0.6","timestamp":"1716139271","ports":[{"port":443,"proto":"tcp","status":"open","reason":"syn-ack","ttl":64}]}
	]`)
	got, err := parseMasscanJSON(jsonArr, "fallback")
	if err != nil {
		t.Fatalf("parse array: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("array form: got %d findings", len(got))
	}

	// Truncated / line-oriented fallback.
	lineForm := []byte("[\n" +
		`{"ip":"10.0.0.5","timestamp":"x","ports":[{"port":22,"proto":"tcp","status":"open","reason":"syn-ack","ttl":64}]},` + "\n" +
		`{"ip":"10.0.0.6","timestamp":"x","ports":[{"port":443,"proto":"tcp","status":"open","reason":"syn-ack","ttl":64}]}` + "\n")
	got, err = parseMasscanJSON(lineForm, "fallback")
	if err != nil {
		t.Fatalf("parse line-form: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("line form: got %d findings", len(got))
	}
}

const fakeMasscanSource = `package main

import "os"

const fixture = ` + "`" + `[
{"ip": "198.51.100.42", "timestamp": "1716139271", "ports": [{"port": 80, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}]},
{"ip": "198.51.100.42", "timestamp": "1716139271", "ports": [{"port": 443, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}]}
]
` + "`" + `

func main() {
	for i, a := range os.Args {
		if a == "-oJ" && i+1 < len(os.Args) {
			_ = os.WriteFile(os.Args[i+1], []byte(fixture), 0o644)
			os.Stdout.WriteString("masscan stdout (fake)\n")
			os.Exit(0)
		}
	}
	os.Stderr.WriteString("fake-masscan: no -oJ arg\n")
	os.Exit(2)
}
`
