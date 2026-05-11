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

func newEwInv(t *testing.T, params map[string]any) Invocation {
	t.Helper()
	return Invocation{
		EngagementID: "test-engagement",
		InvocationID: "inv-ew-1",
		Target:       "10.20.0.11",
		Params:       params,
		Operator:     "tester",
		EvidenceDir:  t.TempDir(),
		Timeout:      5 * time.Second,
	}
}

func buildFakeEvilWinrm(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakeew.go")
	if err := os.WriteFile(src, []byte(fakeEvilWinrmSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakeew"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakeew: %v\n%s", err, out)
	}
	return bin
}

func TestEvilWinrm_DescriptorFields(t *testing.T) {
	w := EvilWinrmWrapper{}
	if w.Name() != "evil_winrm" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T4" {
		t.Errorf("RiskTier: %s want T4", w.RiskTier())
	}
	if w.Category() != "post_exploitation" {
		t.Errorf("Category: %s", w.Category())
	}
}

func TestEvilWinrm_Validate_OK(t *testing.T) {
	err := (EvilWinrmWrapper{}).Validate(newEwInv(t, map[string]any{
		"username": "alice",
		"password": "Password1!",
		"command":  "whoami /all",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestEvilWinrm_Validate_OK_WithHash(t *testing.T) {
	err := (EvilWinrmWrapper{}).Validate(newEwInv(t, map[string]any{
		"username":  "Administrator",
		"ntlm_hash": "31d6cfe0d16ae931b73c59d7e0c089c0",
		"command":   "hostname",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestEvilWinrm_Validate_NoCredentials(t *testing.T) {
	err := (EvilWinrmWrapper{}).Validate(newEwInv(t, map[string]any{
		"username": "alice", "command": "whoami",
	}))
	if err == nil {
		t.Error("expected credential-required error")
	}
}

func TestEvilWinrm_Validate_CommandRequired(t *testing.T) {
	err := (EvilWinrmWrapper{}).Validate(newEwInv(t, map[string]any{
		"username": "alice", "password": "Pwd",
	}))
	if err == nil {
		t.Error("expected command-required error")
	}
}

func TestEvilWinrm_Validate_RejectsMultilineCommand(t *testing.T) {
	for _, bad := range []string{"whoami\nhostname", "whoami\r\nhostname", "first\x00second"} {
		err := (EvilWinrmWrapper{}).Validate(newEwInv(t, map[string]any{
			"username": "alice", "password": "Pwd", "command": bad,
		}))
		if err == nil {
			t.Errorf("expected rejection of multi-line command %q", bad)
		}
	}
}

func TestEvilWinrm_Validate_RejectsLongCommand(t *testing.T) {
	long := strings.Repeat("a", 3000)
	w := EvilWinrmWrapper{MaxCommandLen: 2000}
	err := w.Validate(newEwInv(t, map[string]any{
		"username": "alice", "password": "Pwd", "command": long,
	}))
	if err == nil {
		t.Error("expected too-long-command error")
	}
}

func TestEvilWinrm_Validate_RejectsBadHash(t *testing.T) {
	for _, bad := range []string{"short", "0123456789012345678901234567890Z"} {
		err := (EvilWinrmWrapper{}).Validate(newEwInv(t, map[string]any{
			"username": "alice", "ntlm_hash": bad, "command": "whoami",
		}))
		if err == nil {
			t.Errorf("expected rejection of bad hash %q", bad)
		}
	}
}

func TestEvilWinrm_Validate_RejectsPasswordMetachars(t *testing.T) {
	for _, bad := range []string{"pwd`whoami`", "$(id)", "pwd && ls", "pwd;ls", "pwd\nrm"} {
		err := (EvilWinrmWrapper{}).Validate(newEwInv(t, map[string]any{
			"username": "alice", "password": bad, "command": "whoami",
		}))
		if err == nil {
			t.Errorf("expected rejection of password %q", bad)
		}
	}
}

func TestEvilWinrm_BuildArgs_NoInteractive(t *testing.T) {
	w := EvilWinrmWrapper{}
	inv := newEwInv(t, map[string]any{
		"username": "alice", "password": "Pwd", "command": "whoami",
		"ssl": true,
	})
	args := w.buildArgs(inv)
	joined := strings.Join(args, " ")
	// -i is evil-winrm's required target flag (not interactive!).
	if !strings.Contains(joined, "-i 10.20.0.11") {
		t.Errorf("expected -i 10.20.0.11 (target flag), got %s", joined)
	}
	if !strings.Contains(joined, "-u alice") {
		t.Errorf("expected -u alice, got %s", joined)
	}
	if !strings.Contains(joined, "-p Pwd") {
		t.Errorf("expected -p Pwd, got %s", joined)
	}
	if !strings.Contains(joined, "-S") {
		t.Errorf("expected -S (SSL), got %s", joined)
	}
	if !strings.Contains(joined, "-N") {
		t.Errorf("expected -N (no color), got %s", joined)
	}
}

func TestEvilWinrm_IntelPattern_AdminContext(t *testing.T) {
	stdout := `PRIVILEGES INFORMATION
----------------------

Privilege Name                  State
=============================== ========
SeDebugPrivilege                Enabled
SeImpersonatePrivilege          Enabled
`
	hit := false
	for _, p := range evilWinrmIntelPatterns {
		if p.kind == "admin_context" && p.re.FindString(stdout) != "" {
			hit = true
		}
	}
	if !hit {
		t.Errorf("expected admin_context pattern to match")
	}
}

func TestEvilWinrm_Execute_FakeRecordsCommand(t *testing.T) {
	bin := buildFakeEvilWinrm(t)
	w := EvilWinrmWrapper{BinaryPath: bin}
	out, err := w.Execute(context.Background(), newEwInv(t, map[string]any{
		"username": "alice", "password": "Pwd", "command": "whoami /priv",
	}))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	saw := map[string]bool{}
	for _, f := range out.Findings {
		saw[f.Kind] = true
	}
	if !saw["evil_winrm_run"] {
		t.Error("expected evil_winrm_run finding")
	}
	if !saw["admin_context"] {
		t.Errorf("expected admin_context finding from whoami /priv output, got %v", saw)
	}
	// Verify command was preserved.
	cmdInDetail, _ := out.Findings[0].Detail["command"].(string)
	if cmdInDetail != "whoami /priv" {
		t.Errorf("expected command=whoami /priv, got %q", cmdInDetail)
	}
}

const fakeEvilWinrmSource = `package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

func main() {
	// Read stdin to find what command was piped in.
	scanner := bufio.NewScanner(os.Stdin)
	command := ""
	for scanner.Scan() {
		l := strings.TrimSpace(scanner.Text())
		if l == "exit" {
			break
		}
		if command == "" {
			command = l
		}
	}

	// Mimic evil-winrm banner + prompt + canned output.
	fmt.Println("Evil-WinRM shell v3.6")
	fmt.Println("")
	fmt.Println("*Evil-WinRM* PS C:\\Users\\alice\\Documents> " + command)
	switch {
	case strings.Contains(command, "whoami /priv") || strings.Contains(command, "whoami /all"):
		fmt.Println("PRIVILEGES INFORMATION")
		fmt.Println("----------------------")
		fmt.Println("")
		fmt.Println("Privilege Name                  State")
		fmt.Println("=============================== ========")
		fmt.Println("SeDebugPrivilege                Enabled")
		fmt.Println("SeImpersonatePrivilege          Enabled")
		fmt.Println("SeBackupPrivilege               Disabled")
	case strings.Contains(command, "hostname"):
		fmt.Println("WS01")
	case strings.Contains(command, "Get-LocalGroupMember"):
		fmt.Println("ObjectClass Name                  PrincipalSource")
		fmt.Println("Administrators EXAMPLE\\Domain Admins  ActiveDirectory")
	default:
		fmt.Println("(no output)")
	}
	fmt.Println("*Evil-WinRM* PS C:\\Users\\alice\\Documents> exit")
}
`
