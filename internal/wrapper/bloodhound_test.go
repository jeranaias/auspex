package wrapper

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newBhInv(t *testing.T, params map[string]any) Invocation {
	t.Helper()
	return Invocation{
		EngagementID: "test-engagement",
		InvocationID: "inv-bh-1",
		Target:       "dc.example.local",
		Params:       params,
		Operator:     "tester",
		EvidenceDir:  t.TempDir(),
		Timeout:      5 * time.Second,
	}
}

func buildFakeBloodhound(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakebh.go")
	if err := os.WriteFile(src, []byte(fakeBloodhoundSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakebh"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakebh: %v\n%s", err, out)
	}
	return bin
}

func TestBloodhound_DescriptorFields(t *testing.T) {
	w := BloodhoundWrapper{}
	if w.Name() != "bloodhound" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T3" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "post_exploitation" {
		t.Errorf("Category: %s", w.Category())
	}
}

func TestBloodhound_Validate_OK(t *testing.T) {
	err := (BloodhoundWrapper{}).Validate(newBhInv(t, map[string]any{
		"domain":             "EXAMPLE.LOCAL",
		"username":           "alice",
		"password":           "Pwd1!",
		"collection_methods": []string{"Default", "ACL"},
		"nameserver":         "10.20.0.10",
	}))
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
}

func TestBloodhound_Validate_OK_StringCSVMethods(t *testing.T) {
	err := (BloodhoundWrapper{}).Validate(newBhInv(t, map[string]any{
		"domain": "EXAMPLE.LOCAL", "username": "alice", "password": "Pwd",
		"collection_methods": "Default,Group,ACL",
	}))
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
}

func TestBloodhound_Validate_MissingCredentials(t *testing.T) {
	if err := (BloodhoundWrapper{}).Validate(newBhInv(t, map[string]any{
		"domain": "EXAMPLE.LOCAL", "username": "alice",
	})); err == nil {
		t.Error("expected credential-required error")
	}
}

func TestBloodhound_Validate_RejectsLoggedOn(t *testing.T) {
	err := (BloodhoundWrapper{}).Validate(newBhInv(t, map[string]any{
		"domain": "EXAMPLE.LOCAL", "username": "alice", "password": "Pwd",
		"collection_methods": []string{"LoggedOn"},
	}))
	if err == nil || !strings.Contains(err.Error(), "not in allowlist") {
		t.Errorf("expected LoggedOn rejection, got %v", err)
	}
}

func TestBloodhound_Validate_RejectsAll(t *testing.T) {
	err := (BloodhoundWrapper{}).Validate(newBhInv(t, map[string]any{
		"domain": "EXAMPLE.LOCAL", "username": "alice", "password": "Pwd",
		"collection_methods": []string{"All"},
	}))
	if err == nil {
		t.Error("expected 'All' to be rejected (admin-collectors lumped)")
	}
}

func TestBloodhound_Validate_RejectsPasswordMetachars(t *testing.T) {
	for _, bad := range []string{"$(id)", "pwd`whoami`", "pwd && ls", "pwd;ls"} {
		err := (BloodhoundWrapper{}).Validate(newBhInv(t, map[string]any{
			"domain": "EXAMPLE.LOCAL", "username": "alice", "password": bad,
		}))
		if err == nil {
			t.Errorf("expected rejection of password %q", bad)
		}
	}
}

func TestBloodhound_BuildArgs_HasCollectionFlag(t *testing.T) {
	w := BloodhoundWrapper{}
	inv := newBhInv(t, map[string]any{
		"domain": "EXAMPLE.LOCAL", "username": "alice", "password": "Pwd1!",
		"nameserver":         "10.20.0.10",
		"collection_methods": []string{"Default", "ACL"},
	})
	methods, _ := w.parseMethods(inv.Params)
	args := w.buildArgs(inv, methods, "/tmp/out")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-c Default,ACL") {
		t.Errorf("expected -c Default,ACL, got %s", joined)
	}
	if !strings.Contains(joined, "-d EXAMPLE.LOCAL") {
		t.Errorf("expected -d EXAMPLE.LOCAL, got %s", joined)
	}
	if !strings.Contains(joined, "-u alice") {
		t.Errorf("expected -u alice, got %s", joined)
	}
	if !strings.Contains(joined, "-dc dc.example.local") {
		t.Errorf("expected -dc dc.example.local, got %s", joined)
	}
	if !strings.Contains(joined, "-ns 10.20.0.10") {
		t.Errorf("expected -ns 10.20.0.10, got %s", joined)
	}
	if !strings.Contains(joined, "--zip") {
		t.Errorf("expected --zip, got %s", joined)
	}
}

func TestBloodhound_IntelPattern_ObjectsCollected(t *testing.T) {
	stdout := `INFO: Connected to LDAP://dc.example.local
INFO: Found AD domain: example.local
INFO: Connecting to LDAP server: 10.20.0.10
INFO: Collected 234 users
INFO: Collected 56 groups
INFO: Collected 7 computers
`
	saw := map[string]bool{}
	for _, p := range bloodhoundIntelPatterns {
		for _, m := range p.re.FindAllStringSubmatch(stdout, -1) {
			saw[p.kind] = true
			_ = m
		}
	}
	if !saw["bloodhound_objects_collected"] {
		t.Errorf("expected bloodhound_objects_collected pattern hit")
	}
	if !saw["bloodhound_dc_reached"] {
		t.Errorf("expected bloodhound_dc_reached pattern hit")
	}
}

func TestBloodhound_Execute_FakeBinaryDropsJSON(t *testing.T) {
	bin := buildFakeBloodhound(t)
	w := BloodhoundWrapper{BinaryPath: bin}
	out, err := w.Execute(context.Background(), newBhInv(t, map[string]any{
		"domain": "EXAMPLE.LOCAL", "username": "alice", "password": "Pwd",
		"collection_methods": []string{"Default"},
	}))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	saw := map[string]bool{}
	for _, f := range out.Findings {
		saw[f.Kind] = true
	}
	if !saw["bloodhound_run"] {
		t.Error("expected primary bloodhound_run finding")
	}
	if !saw["bloodhound_artifact"] {
		t.Errorf("expected bloodhound_artifact (JSON file emitted by fake), got findings: %v", saw)
	}
}

// fakeBloodhoundSource is a Go program that mimics bloodhound-python
// output: drops a couple of JSON files in CWD + writes some log
// lines to stdout.
const fakeBloodhoundSource = `package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	cwd, _ := os.Getwd()
	args := os.Args[1:]
	// Find -op prefix arg.
	opPrefix := "auspex_"
	for i, a := range args {
		if a == "-op" && i+1 < len(args) {
			opPrefix = args[i+1]
		}
	}
	// If -op points to a path, use its basename as prefix.
	base := filepath.Base(opPrefix)
	dir := filepath.Dir(opPrefix)
	if !filepath.IsAbs(dir) {
		dir = cwd
	}
	_ = os.MkdirAll(dir, 0o700)

	// Drop fake JSON artifacts.
	for _, kind := range []string{"users", "groups", "computers", "domains"} {
		path := filepath.Join(dir, base+"_"+kind+".json")
		_ = os.WriteFile(path, []byte("{}"), 0o600)
	}

	fmt.Println("INFO: Connected to LDAP://dc.example.local")
	fmt.Println("INFO: Found AD domain: example.local")
	fmt.Println("INFO: Collected 234 users")
	fmt.Println("INFO: Collected 56 groups")
	fmt.Println("INFO: Collected 7 computers")
	_ = strings.HasPrefix("", "") // silence unused warning if any
}
`
