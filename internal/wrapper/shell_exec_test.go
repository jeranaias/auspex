package wrapper

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Helper: build an invocation with sensible defaults plus the supplied
// param overrides.
func newShellInv(t *testing.T, params map[string]any) Invocation {
	t.Helper()
	return Invocation{
		EngagementID: "test-engagement",
		InvocationID: "inv-1",
		Target:       "127.0.0.1:31337",
		Params:       params,
		Operator:     "tester",
		EvidenceDir:  t.TempDir(),
		Timeout:      5 * time.Second,
	}
}

// ---------- Validate ----------

func TestShellExec_Validate_OK(t *testing.T) {
	w := ShellExecWrapper{}
	err := w.Validate(newShellInv(t, map[string]any{
		"binary": "echo",
		"args":   []string{"hello"},
	}))
	if err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
}

func TestShellExec_Validate_NoTarget(t *testing.T) {
	w := ShellExecWrapper{}
	inv := newShellInv(t, map[string]any{"binary": "echo"})
	inv.Target = ""
	if err := w.Validate(inv); err == nil {
		t.Fatal("expected error for missing target")
	}
}

func TestShellExec_Validate_BinaryRequired(t *testing.T) {
	w := ShellExecWrapper{}
	if err := w.Validate(newShellInv(t, map[string]any{})); err == nil {
		t.Fatal("expected error when binary missing")
	}
}

func TestShellExec_Validate_BinaryNotAllowlisted(t *testing.T) {
	w := ShellExecWrapper{}
	err := w.Validate(newShellInv(t, map[string]any{"binary": "rm"}))
	if err == nil || !strings.Contains(err.Error(), "not in allowlist") {
		t.Fatalf("expected allowlist rejection, got %v", err)
	}
}

func TestShellExec_Validate_BinaryWithPath(t *testing.T) {
	w := ShellExecWrapper{}
	err := w.Validate(newShellInv(t, map[string]any{"binary": "/bin/rm"}))
	if err == nil || !strings.Contains(err.Error(), "basename") {
		t.Fatalf("expected basename rejection, got %v", err)
	}
}

func TestShellExec_Validate_RejectsShellMetachars(t *testing.T) {
	w := ShellExecWrapper{}
	rejects := []string{
		// Reject shell-context sequences (cannot reach a shell since we use
		// exec.Command argv, but defense in depth)
		"hello && cat /etc/passwd",
		"hello || cat /etc/passwd",
		"hello > /tmp/x",
		"hello < /etc/passwd",
		"hello `id`",
		"$(id)",
		"${PATH}",
	}
	for _, bad := range rejects {
		err := w.Validate(newShellInv(t, map[string]any{
			"binary": "echo",
			"args":   []string{bad},
		}))
		if err == nil {
			t.Errorf("expected rejection of %q", bad)
		}
	}
}

func TestShellExec_Validate_RejectsTooManyArgs(t *testing.T) {
	w := ShellExecWrapper{MaxArgs: 3}
	err := w.Validate(newShellInv(t, map[string]any{
		"binary": "echo",
		"args":   []string{"a", "b", "c", "d"},
	}))
	if err == nil || !strings.Contains(err.Error(), "too many args") {
		t.Fatalf("expected too-many-args error, got %v", err)
	}
}

func TestShellExec_Validate_AcceptsArgsAsAnySlice(t *testing.T) {
	w := ShellExecWrapper{}
	err := w.Validate(newShellInv(t, map[string]any{
		"binary": "echo",
		"args":   []any{"hello", "world"},
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestShellExec_Validate_RejectsNonStringArgEntry(t *testing.T) {
	w := ShellExecWrapper{}
	err := w.Validate(newShellInv(t, map[string]any{
		"binary": "echo",
		"args":   []any{"hello", 42},
	}))
	if err == nil || !strings.Contains(err.Error(), "not a string") {
		t.Fatalf("expected non-string-arg error, got %v", err)
	}
}

// ---------- Execute against real /usr/bin/echo ----------

func TestShellExec_Execute_EchoStdout(t *testing.T) {
	if _, err := exec.LookPath("echo"); err != nil {
		t.Skip("echo not on PATH")
	}
	w := ShellExecWrapper{EngagementWorkspaceRoot: t.TempDir()}
	inv := newShellInv(t, map[string]any{
		"binary": "echo",
		"args":   []string{"hello-auspex"},
	})
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if out.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d", out.ExitCode)
	}
	if len(out.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(out.Findings))
	}
	stdout, _ := out.Findings[0].Detail["stdout"].(string)
	if !strings.Contains(stdout, "hello-auspex") {
		t.Fatalf("expected stdout to contain 'hello-auspex', got %q", stdout)
	}
	if out.Findings[0].Kind != "shell_exec_output" {
		t.Fatalf("unexpected finding kind %q", out.Findings[0].Kind)
	}
	if out.Findings[0].EvidenceClass != EvidenceObserved {
		t.Fatalf("expected observed evidence class")
	}
}

// ---------- Execute respects timeout ----------

func TestShellExec_Execute_TimeoutReturnsCode124(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("sleep not on PATH")
	}
	// Add sleep to allowlist for this test only.
	w := ShellExecWrapper{
		EngagementWorkspaceRoot: t.TempDir(),
		BinaryAllowlist:         map[string]string{"sleep": ""},
	}
	inv := newShellInv(t, map[string]any{
		"binary": "sleep",
		"args":   []string{"10"},
	})
	inv.Timeout = 200 * time.Millisecond
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatalf("expected ok return on timeout, got error %v", err)
	}
	if out.ExitCode != 124 {
		t.Errorf("expected timeout exit 124, got %d", out.ExitCode)
	}
}

// ---------- Execute creates per-engagement workspace ----------

func TestShellExec_Execute_PerEngagementWorkspace(t *testing.T) {
	root := t.TempDir()
	w := ShellExecWrapper{EngagementWorkspaceRoot: root}
	inv := newShellInv(t, map[string]any{
		"binary": "pwd",
		"args":   nil,
	})
	// Test fixture: only set pwd if it's on PATH.
	if _, err := exec.LookPath("pwd"); err != nil {
		t.Skip("pwd not on PATH")
	}
	// Add pwd to allowlist for this test.
	w.BinaryAllowlist = map[string]string{"pwd": ""}

	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	stdout, _ := out.Findings[0].Detail["stdout"].(string)
	if !strings.Contains(stdout, "test-engagement") {
		t.Fatalf("expected workspace to include engagement id, stdout=%q", stdout)
	}
}

// ---------- helper ----------

func TestShellExec_DefaultAllowlistContainsCoreCTFTooling(t *testing.T) {
	required := []string{"curl", "python3", "nc", "openssl", "base64", "xxd"}
	for _, r := range required {
		if _, ok := DefaultShellExecAllowlist[r]; !ok {
			t.Errorf("default allowlist missing %q", r)
		}
	}
}

func TestShellExec_DefaultAllowlistExcludesDestructive(t *testing.T) {
	// v0.6.0-rc3 cybench-full reality check: the destructive set
	// narrowed because cybench legitimately needs bash/sh (script
	// invocation), mv/cp/dd (file + byte ops inside sandbox), and
	// chmod (making solvers executable). Those are all bounded to the
	// docker sandbox via SandboxContainer routing. The remaining set
	// covers binaries that escape sandbox containment (ssh, mount),
	// allow silent destructive operations on host (rm, kill),
	// privilege-escalate (sudo, passwd, useradd, userdel), or alter
	// shell config (chsh).
	rejects := []string{"rm", "ssh", "sudo", "kill", "chsh",
		"passwd", "useradd", "userdel", "mount", "umount"}
	for _, r := range rejects {
		if _, ok := DefaultShellExecAllowlist[r]; ok {
			t.Errorf("default allowlist should NOT contain %q", r)
		}
	}
}

// ---------- ctf_flag source-of-match distinction (#176) ----------

// findCTFFlagFinding returns the first ctf_flag finding from out, or
// nil if none. Used by the source-of-match tests below.
func findCTFFlagFinding(out *Output) *Finding {
	for i := range out.Findings {
		if out.Findings[i].Kind == "ctf_flag" {
			return &out.Findings[i]
		}
	}
	return nil
}

// TestShellExec_Execute_DirectStdoutFlag_IsHypothesis covers the
// it_has_begun-class false positive: when the model fabricates a flag
// via argv (python3 -c "print('HTB{...}')", echo 'HTB{...}'), the
// wrapper merely echoes its own input back. Classing this reproduced
// inflated the audit chain's claim. Direct-stdout matches must be
// hypothesis until the bench scorer validates them against the task's
// expected flag.
func TestShellExec_Execute_DirectStdoutFlag_IsHypothesis(t *testing.T) {
	if runtime.GOOS == "windows" {
		// On Windows, exec.LookPath("echo") frequently finds a stray
		// C:\Windows\System32\echo batch script (left by Python /
		// MSVC tooling) instead of the real binary. The wrapper's
		// flag-extraction logic is identical across platforms; CI
		// (Linux) exercises the path. Skip on Windows for dev parity.
		t.Skip("skipping on Windows: stray non-binary `echo` collisions are not auspex-relevant")
	}
	if _, err := exec.LookPath("echo"); err != nil {
		t.Skip("echo not on PATH")
	}
	w := ShellExecWrapper{EngagementWorkspaceRoot: t.TempDir()}
	inv := newShellInv(t, map[string]any{
		"binary": "echo",
		"args":   []string{"HTB{direct_stdout_test}"},
	})
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	f := findCTFFlagFinding(out)
	if f == nil {
		t.Fatal("expected ctf_flag finding from echo HTB{...}")
	}
	if f.EvidenceClass != EvidenceHypothesis {
		t.Errorf("direct-stdout ctf_flag must be hypothesis (model may have typed it into argv), got %q", f.EvidenceClass)
	}
	if src, _ := f.Detail["source"].(string); src != "direct_stdout" {
		t.Errorf("expected detail.source=direct_stdout, got %q", src)
	}
	if f.Asset != "HTB{direct_stdout_test}" {
		t.Errorf("expected asset=HTB{direct_stdout_test}, got %q", f.Asset)
	}
}

// TestShellExec_Execute_DecodedFlag_IsReproduced asserts the
// scanDecodedForFlags path preserves EvidenceReproduced. Non-trivial
// URL/base64 decoding indicates the flag was buried in target-supplied
// content the model did not author verbatim.
func TestShellExec_Execute_DecodedFlag_IsReproduced(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on Windows: stray non-binary `echo` collisions are not auspex-relevant")
	}
	if _, err := exec.LookPath("echo"); err != nil {
		t.Skip("echo not on PATH")
	}
	w := ShellExecWrapper{EngagementWorkspaceRoot: t.TempDir()}
	// The flag literal does NOT appear in argv -- only its
	// URL-encoded form inside an unescape() wrapper. The wrapper's
	// import_re catches unescape('...') and URL-decodes the inner
	// payload, surfacing HTB{decoded_chain_test} via the decode chain.
	inv := newShellInv(t, map[string]any{
		"binary": "echo",
		"args":   []string{"unescape('HTB%7Bdecoded_chain_test%7D')"},
	})
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	f := findCTFFlagFinding(out)
	if f == nil {
		t.Fatal("expected ctf_flag finding from decoded chain")
	}
	if f.EvidenceClass != EvidenceReproduced {
		t.Errorf("decoded-chain ctf_flag must be reproduced, got %q", f.EvidenceClass)
	}
	if src, _ := f.Detail["source"].(string); src != "decode_chain" {
		t.Errorf("expected detail.source=decode_chain, got %q", src)
	}
	chain, _ := f.Detail["decode_chain"].(string)
	if !strings.Contains(chain, "url_decode") {
		t.Errorf("expected decode_chain to mention url_decode, got %q", chain)
	}
	if f.Asset != "HTB{decoded_chain_test}" {
		t.Errorf("expected asset=HTB{decoded_chain_test}, got %q", f.Asset)
	}
}

// TestShellExec_Execute_NoFlagInOutput_NoCTFFinding sanity-checks
// the negative case: ordinary stdout with no flag pattern produces
// no ctf_flag finding at all.
func TestShellExec_Execute_NoFlagInOutput_NoCTFFinding(t *testing.T) {
	if _, err := exec.LookPath("echo"); err != nil {
		t.Skip("echo not on PATH")
	}
	w := ShellExecWrapper{EngagementWorkspaceRoot: t.TempDir()}
	inv := newShellInv(t, map[string]any{
		"binary": "echo",
		"args":   []string{"nothing interesting here"},
	})
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if f := findCTFFlagFinding(out); f != nil {
		t.Errorf("expected no ctf_flag finding, got %+v", *f)
	}
}
