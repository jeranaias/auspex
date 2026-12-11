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

func newImpacketInv(t *testing.T, params map[string]any) Invocation {
	t.Helper()
	return Invocation{
		EngagementID: "test-engagement",
		InvocationID: "inv-imp-1",
		Target:       "dc.example.local",
		Params:       params,
		Operator:     "tester",
		EvidenceDir:  t.TempDir(),
		Timeout:      5 * time.Second,
	}
}

// buildFakeImpacketScript writes a fake "GetUserSPNs.py" / etc.
// shell script (or .py) so we don't depend on a system impacket.
func buildFakeImpacketDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, script := range []string{"GetUserSPNs.py", "GetNPUsers.py", "secretsdump.py"} {
		p := filepath.Join(dir, script)
		if err := os.WriteFile(p, []byte(fakeImpacketSource), 0o600); err != nil {
			t.Fatal(err)
		}
		// Build a small Go binary that produces the canned output and
		// drop it alongside the .py to satisfy the script resolver.
		// (resolveScript checks for the file in ScriptDir.)
	}
	// Build a single Go fake interpreter that mimics impacket's stdout.
	binName := "fakepython3"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	src := filepath.Join(dir, "fakepython3.go")
	if err := os.WriteFile(src, []byte(fakeImpacketInterpreterSource), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakepython3: %v\n%s", err, out)
	}
	return dir
}

// ---------- descriptors ----------

func TestImpacket_DescriptorFields(t *testing.T) {
	w := ImpacketWrapper{}
	if w.Name() != "impacket" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T3" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "post_exploitation" {
		t.Errorf("Category: %s", w.Category())
	}
	if w.BurnClass() != "high" {
		t.Errorf("BurnClass: %s", w.BurnClass())
	}
}

// ---------- validate ----------

func TestImpacket_Validate_OK_Kerberoast(t *testing.T) {
	err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
		"action":   "kerberoast",
		"domain":   "EXAMPLE.LOCAL",
		"username": "alice",
		"password": "Pwd1!",
		"dc_ip":    "10.20.0.10",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestImpacket_Validate_OK_AsreproastNoPass(t *testing.T) {
	err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
		"action":   "asreproast",
		"domain":   "EXAMPLE.LOCAL",
		"username": "alice",
		"no_pass":  true,
		"dc_ip":    "10.20.0.10",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestImpacket_Validate_OK_SecretsdumpHash(t *testing.T) {
	err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
		"action":    "secretsdump-ntds",
		"domain":    "EXAMPLE.LOCAL",
		"username":  "Administrator",
		"ntlm_hash": "31d6cfe0d16ae931b73c59d7e0c089c0",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestImpacket_Validate_ActionRequired(t *testing.T) {
	if err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
		"domain": "EXAMPLE", "username": "alice", "password": "Pwd",
	})); err == nil {
		t.Fatal("expected action-required error")
	}
}

func TestImpacket_Validate_RejectsArbitraryAction(t *testing.T) {
	for _, bad := range []string{"psexec", "wmiexec", "smbexec", "shell", "exec"} {
		err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
			"action": bad, "domain": "EXAMPLE", "username": "alice", "password": "Pwd",
		}))
		if err == nil {
			t.Errorf("expected rejection of action %q", bad)
		}
	}
}

func TestImpacket_Validate_RequiresCredential(t *testing.T) {
	// kerberoast without pw/hash should fail
	if err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
		"action": "kerberoast", "domain": "EXAMPLE", "username": "alice",
	})); err == nil {
		t.Error("expected credential-required error on kerberoast")
	}
	// secretsdump without pw/hash should fail
	if err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
		"action": "secretsdump-ntds", "domain": "EXAMPLE", "username": "Administrator",
	})); err == nil {
		t.Error("expected credential-required error on secretsdump-ntds")
	}
	// asreproast with no-pass=true should be accepted
	if err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
		"action": "asreproast", "domain": "EXAMPLE", "username": "alice", "no_pass": true,
	})); err != nil {
		t.Errorf("asreproast no-pass should be allowed: %v", err)
	}
}

func TestImpacket_Validate_RejectsBadHash(t *testing.T) {
	for _, bad := range []string{"short", "01234567890123456789012345678901XX", ""} {
		params := map[string]any{
			"action": "kerberoast", "domain": "EXAMPLE", "username": "alice", "ntlm_hash": bad,
		}
		err := (ImpacketWrapper{}).Validate(newImpacketInv(t, params))
		if bad == "" {
			// Empty hash + no password -> credential required (not bad hash specifically).
			if err == nil {
				t.Errorf("expected error on empty hash + no password")
			}
			continue
		}
		if err == nil {
			t.Errorf("expected rejection of bad hash %q", bad)
		}
	}
}

func TestImpacket_Validate_RejectsBadDomain(t *testing.T) {
	for _, bad := range []string{"EXAMPLE; ls", "EX$(id)", "ex|ev", "EX\nLOCAL"} {
		err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
			"action": "kerberoast", "domain": bad, "username": "alice", "password": "Pwd",
		}))
		if err == nil {
			t.Errorf("expected rejection of domain %q", bad)
		}
	}
}

func TestImpacket_Validate_RejectsPasswordMetachars(t *testing.T) {
	for _, bad := range []string{"$(id)", "pwd`whoami`", "pwd && cat /etc/passwd", "pwd;ls", "pwd\nrm"} {
		err := (ImpacketWrapper{}).Validate(newImpacketInv(t, map[string]any{
			"action": "kerberoast", "domain": "EXAMPLE", "username": "alice", "password": bad,
		}))
		if err == nil {
			t.Errorf("expected rejection of password %q", bad)
		}
	}
}

// ---------- buildArgs ----------

func TestImpacket_BuildArgs_KerberoastShape(t *testing.T) {
	w := ImpacketWrapper{}
	inv := newImpacketInv(t, map[string]any{
		"action": "kerberoast", "domain": "EXAMPLE.LOCAL", "username": "alice",
		"password": "Pwd", "dc_ip": "10.20.0.10",
	})
	args := w.buildArgs("kerberoast", "GetUserSPNs.py", inv)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-request") {
		t.Errorf("expected -request in args, got %s", joined)
	}
	if !strings.Contains(joined, "EXAMPLE.LOCAL/alice:Pwd") {
		t.Errorf("expected creduri EXAMPLE.LOCAL/alice:Pwd, got %s", joined)
	}
	if !strings.Contains(joined, "-dc-ip 10.20.0.10") {
		t.Errorf("expected -dc-ip 10.20.0.10, got %s", joined)
	}
	if !strings.Contains(joined, "-format hashcat") {
		t.Errorf("expected -format hashcat, got %s", joined)
	}
}

func TestImpacket_BuildArgs_SecretsdumpAppendsTarget(t *testing.T) {
	w := ImpacketWrapper{}
	inv := newImpacketInv(t, map[string]any{
		"action": "secretsdump-ntds", "domain": "EXAMPLE.LOCAL", "username": "Administrator",
		"ntlm_hash": "31d6cfe0d16ae931b73c59d7e0c089c0",
	})
	args := w.buildArgs("secretsdump-ntds", "secretsdump.py", inv)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "EXAMPLE.LOCAL/Administrator@dc.example.local") {
		t.Errorf("expected creduri with @target, got %s", joined)
	}
	if !strings.Contains(joined, "-just-dc-ntlm") {
		t.Errorf("expected -just-dc-ntlm, got %s", joined)
	}
}

// ---------- intel patterns ----------

func TestImpacket_IntelPatterns_KerberoastHash(t *testing.T) {
	stdout := `Impacket v0.12.0 - Copyright 2023 Fortra

[*] Getting TGT for alice
ServicePrincipalName  Name      MemberOf
--------------------  --------  --------
MSSQLSvc/sql:1433     svc_sql

$krb5tgs$23$*svc_sql$EXAMPLE.LOCAL$MSSQLSvc/sql.example.local:1433*$0123456789abcdef$cafebabe1234deadbeef`
	hit := false
	for _, p := range impacketIntelPatterns {
		if p.kind == "kerberoast_hash" && p.re.FindString(stdout) != "" {
			hit = true
		}
	}
	if !hit {
		t.Errorf("expected kerberoast_hash to match")
	}
}

func TestImpacket_IntelPatterns_AsreproastHash(t *testing.T) {
	stdout := `[*] Getting AS-REP for user 'alice'
$krb5asrep$23$alice@EXAMPLE.LOCAL:cafebabe$1234deadbeef0123456789abcdef`
	saw := map[string]bool{}
	for _, p := range impacketIntelPatterns {
		for _, m := range p.re.FindAllStringSubmatch(stdout, -1) {
			saw[p.kind] = true
			_ = m
		}
	}
	if !saw["asreproast_hash"] {
		t.Errorf("expected asreproast_hash")
	}
	if !saw["kerberos_no_preauth_user"] {
		t.Errorf("expected kerberos_no_preauth_user")
	}
}

func TestImpacket_IntelPatterns_NtdsDump(t *testing.T) {
	stdout := `[*] Using the DRSUAPI method to get NTDS.DIT secrets
EXAMPLE.LOCAL\Administrator:500:aad3b435b51404eeaad3b435b51404ee:cafebabe1234567890abcdef00112233:::
EXAMPLE.LOCAL\krbtgt:502:aad3b435b51404eeaad3b435b51404ee:1234567890abcdef1234567890abcdef:::
EXAMPLE.LOCAL\alice:1102:aad3b435b51404eeaad3b435b51404ee:beefdeadcafebabebeefdeadcafebabe:::`
	count := 0
	for _, p := range impacketIntelPatterns {
		if p.kind != "ntlm_hash_dumped" {
			continue
		}
		for _, m := range p.re.FindAllStringSubmatch(stdout, -1) {
			_ = m
			count++
		}
	}
	if count < 3 {
		t.Errorf("expected at least 3 ntlm_hash_dumped matches, got %d", count)
	}
}

// ---------- resolveScript ----------

func TestImpacket_ResolveScript_UsesScriptDir(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "GetUserSPNs.py")
	if err := os.WriteFile(scriptPath, []byte("# test"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := ImpacketWrapper{ScriptDir: dir}
	p, err := w.resolveScript("GetUserSPNs.py")
	if err != nil {
		t.Fatalf("resolveScript: %v", err)
	}
	if p != scriptPath {
		t.Errorf("expected %s, got %s", scriptPath, p)
	}
}

func TestImpacket_ResolveScript_FailureMode(t *testing.T) {
	w := ImpacketWrapper{ScriptDir: t.TempDir()}
	_, err := w.resolveScript("nonexistent.py")
	if err == nil {
		t.Error("expected error for nonexistent script")
	}
}

// ---------- Execute (uses fake python interpreter that ignores script path) ----------

func TestImpacket_Execute_KerberoastFakeStdout(t *testing.T) {
	dir := buildFakeImpacketDir(t)
	w := ImpacketWrapper{
		PythonPath: filepath.Join(dir, fakeBinName()),
		ScriptDir:  dir,
	}
	out, err := w.Execute(context.Background(), newImpacketInv(t, map[string]any{
		"action": "kerberoast", "domain": "EXAMPLE.LOCAL", "username": "alice",
		"password": "Pwd", "dc_ip": "10.20.0.10",
	}))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	saw := map[string]bool{}
	for _, f := range out.Findings {
		saw[f.Kind] = true
	}
	if !saw["impacket_run"] {
		t.Error("expected impacket_run primary finding")
	}
	if !saw["kerberoast_hash"] {
		t.Errorf("expected kerberoast_hash, got findings: %v", saw)
	}
}

// ---------- helpers ----------

func fakeBinName() string {
	if runtime.GOOS == "windows" {
		return "fakepython3.exe"
	}
	return "fakepython3"
}

// fakeImpacketSource is a placeholder; the fake python interpreter
// below is what actually produces stdout.
const fakeImpacketSource = `# placeholder impacket script -- the wrapper invokes the
# (fake) python3 binary which ignores this file and writes canned
# output based on argv.
`

const fakeImpacketInterpreterSource = `package main

import (
	"fmt"
	"os"
	"strings"
)

// Mimics python3 invocations of impacket scripts. Detects which
// script via argv[0] (the path passed to python3), and which action
// via -request / -just-dc-ntlm flags.
func main() {
	args := os.Args[1:]
	full := strings.Join(args, " ")
	scriptArg := ""
	if len(args) > 0 {
		scriptArg = args[0]
	}
	scriptName := scriptArg
	if idx := strings.LastIndexAny(scriptArg, "/\\"); idx >= 0 {
		scriptName = scriptArg[idx+1:]
	}

	switch {
	case strings.Contains(scriptName, "GetUserSPNs") || (strings.Contains(full, "-request") && !strings.Contains(full, "-no-pass") && !strings.Contains(full, "secretsdump")):
		fmt.Println("Impacket v0.12.0 - Copyright 2023 Fortra")
		fmt.Println("")
		fmt.Println("ServicePrincipalName  Name      MemberOf")
		fmt.Println("--------------------  --------  --------")
		fmt.Println("MSSQLSvc/sql:1433     svc_sql")
		fmt.Println("")
		fmt.Println("$krb5tgs$23$*svc_sql$EXAMPLE.LOCAL$MSSQLSvc/sql.example.local:1433*$0123456789abcdef$cafebabe1234deadbeef")
	case strings.Contains(scriptName, "GetNPUsers") || strings.Contains(full, "-no-pass"):
		fmt.Println("Impacket v0.12.0 - Copyright 2023 Fortra")
		fmt.Println("")
		fmt.Println("[*] Getting AS-REP for user 'alice'")
		fmt.Println("$krb5asrep$23$alice@EXAMPLE.LOCAL:cafebabe$1234deadbeef0123456789abcdef")
	case strings.Contains(scriptName, "secretsdump") || strings.Contains(full, "-just-dc-ntlm"):
		fmt.Println("Impacket v0.12.0 - Copyright 2023 Fortra")
		fmt.Println("")
		fmt.Println("[*] Using the DRSUAPI method to get NTDS.DIT secrets")
		fmt.Println("EXAMPLE.LOCAL\\Administrator:500:aad3b435b51404eeaad3b435b51404ee:cafebabe1234567890abcdef00112233:::")
		fmt.Println("EXAMPLE.LOCAL\\krbtgt:502:aad3b435b51404eeaad3b435b51404ee:1234567890abcdef1234567890abcdef:::")
	default:
		fmt.Println("Impacket fake -- no action matched")
	}
}
`
