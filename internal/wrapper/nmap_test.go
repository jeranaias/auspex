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

// buildFakeNmap compiles a tiny Go program that mimics nmap's -oX
// behavior, so wrapper tests don't depend on a system nmap. The fake
// writes a fixture XML to whatever path -oX names, then exits 0.
func buildFakeNmap(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakenmap.go")
	if err := os.WriteFile(src, []byte(fakeNmapSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakenmap"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakenmap: %v\n%s", err, out)
	}
	return bin
}

func TestNmap_DescriptorFields(t *testing.T) {
	w := NmapWrapper{}
	if w.Name() != "nmap" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T2" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "recon_active" {
		t.Errorf("Category: %s", w.Category())
	}
	if len(w.SideEffectsDeclared()) < 2 {
		t.Errorf("SideEffectsDeclared: too few: %v", w.SideEffectsDeclared())
	}
}

func TestNmap_Validate_TargetRequired(t *testing.T) {
	if err := (NmapWrapper{}).Validate(Invocation{Target: ""}); err == nil {
		t.Error("expected error on empty target")
	}
	if err := (NmapWrapper{}).Validate(Invocation{Target: "x"}); err != nil {
		t.Errorf("validate basic: %v", err)
	}
}

func TestNmap_Validate_AllowlistEnforced(t *testing.T) {
	bad := Invocation{
		Target: "x",
		Params: map[string]any{"args": "--script vuln"},
	}
	if err := (NmapWrapper{}).Validate(bad); err == nil {
		t.Error("expected error on disallowed --script")
	}
	good := Invocation{
		Target: "x",
		Params: map[string]any{"args": "-sT -sV --top-ports 100"},
	}
	if err := (NmapWrapper{}).Validate(good); err != nil {
		t.Errorf("validate allowed args: %v", err)
	}
}

func TestNmap_Validate_OAndScriptRejected(t *testing.T) {
	for _, badFlag := range []string{"-O", "--script", "-A", "--osscan-guess"} {
		err := (NmapWrapper{}).Validate(Invocation{
			Target: "x",
			Params: map[string]any{"args": badFlag},
		})
		if err == nil {
			t.Errorf("expected %s to be rejected", badFlag)
		}
	}
}

func TestNmap_ParseXML_RealFixture(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "nmap-acme.xml"))
	if err != nil {
		t.Fatal(err)
	}
	findings, err := parseNmapXML(data, "acme.example")
	if err != nil {
		t.Fatal(err)
	}
	openPorts := 0
	services := 0
	for _, f := range findings {
		switch f.Kind {
		case "open_port":
			openPorts++
		case "service":
			services++
		}
	}
	if openPorts != 2 {
		t.Errorf("expected 2 open ports, got %d (findings=%v)", openPorts, findings)
	}
	if services < 1 {
		t.Errorf("expected at least one service banner, got %d", services)
	}
}

func TestNmap_ParseXML_HostDown(t *testing.T) {
	xmlData := []byte(`<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
  </host>
</nmaprun>`)
	findings, err := parseNmapXML(xmlData, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Kind != "host_down" {
		t.Errorf("expected one host_down finding, got %+v", findings)
	}
}

func TestNmap_ParseXML_Empty(t *testing.T) {
	if _, err := parseNmapXML(nil, "x"); err == nil {
		t.Error("expected error on empty XML")
	}
	// Non-nmaprun XML must be rejected — silently accepting random XML
	// could mask a misbehaving nmap binary or a tampered evidence file.
	if _, err := parseNmapXML([]byte("<not-nmap/>"), "x"); err == nil {
		t.Error("expected error on non-nmaprun XML root")
	}
}

func TestNmap_BinaryNotFoundFailsCleanly(t *testing.T) {
	w := NmapWrapper{BinaryPath: filepath.Join(t.TempDir(), "no-such-binary")}
	_, err := w.Execute(context.Background(), Invocation{Target: "x"})
	if err == nil {
		t.Error("expected error when binary does not exist")
	}
}

func TestNmap_ExecuteWithFakeNmap(t *testing.T) {
	bin := buildFakeNmap(t)
	dir := t.TempDir()

	w := NmapWrapper{BinaryPath: bin}
	out, err := w.Execute(context.Background(), Invocation{
		Target:      "acme.example",
		EvidenceDir: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.ExitCode != 0 {
		t.Errorf("exit code: %d", out.ExitCode)
	}
	openCount := 0
	for _, f := range out.Findings {
		if f.Kind == "open_port" {
			openCount++
		}
	}
	if openCount < 2 {
		t.Errorf("expected >=2 open_port findings, got %d", openCount)
	}

	for _, name := range []string{"nmap.xml", "stdout.log", "findings.yaml"} {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("missing evidence file %s: %v", name, err)
			continue
		}
		if info.Size() == 0 && name == "nmap.xml" {
			t.Errorf("nmap.xml should not be empty")
		}
	}
}

func TestNmap_StringsParam(t *testing.T) {
	cases := []struct {
		in      any
		want    []string
		wantErr bool
	}{
		{"-sT -sV", []string{"-sT", "-sV"}, false},
		{[]string{"-sT", "-sV"}, []string{"-sT", "-sV"}, false},
		{[]any{"-sT", "-sV"}, []string{"-sT", "-sV"}, false},
		{42, nil, true},
	}
	for i, tc := range cases {
		got, err := stringsParam(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("case %d: expected error", i)
			}
			continue
		}
		if err != nil {
			t.Errorf("case %d: %v", i, err)
			continue
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("case %d: got %v, want %v", i, got, tc.want)
		}
	}
}

// fakeNmapSource is a minimal Go program that mimics nmap's -oX <path>
// behavior — writes a fixture XML to that path and exits 0. Used so
// wrapper Execute tests don't depend on a system-installed nmap.
const fakeNmapSource = `package main

import "os"

const fixture = ` + "`" + `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="" start="1747929600" version="7.94">
<host>
  <status state="up" reason="user-set"/>
  <address addr="93.184.216.34" addrtype="ipv4"/>
  <ports>
    <port protocol="tcp" portid="80">
      <state state="open" reason="syn-ack"/>
      <service name="http" product="nginx" version="1.24.0"/>
    </port>
    <port protocol="tcp" portid="443">
      <state state="open" reason="syn-ack"/>
      <service name="https" product="nginx" version="1.24.0" tunnel="ssl"/>
    </port>
  </ports>
</host>
</nmaprun>
` + "`" + `

func main() {
	for i, a := range os.Args {
		if a == "-oX" && i+1 < len(os.Args) {
			_ = os.WriteFile(os.Args[i+1], []byte(fixture), 0o644)
			os.Stdout.WriteString("nmap stdout (fake)\n")
			os.Exit(0)
		}
	}
	os.Stderr.WriteString("fake-nmap: no -oX arg\n")
	os.Exit(2)
}
`
