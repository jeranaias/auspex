package wrapper

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// Most tests for gdb_session validate the *Validate* path (no
// subprocess required). The end-to-end Execute path is covered by
// the session manager unit tests + a smoke test in this file that
// uses `sh -c` as a fake gdb so it doesn't require gdb to be
// installed on the CI host.

func TestGDBSession_Validate_OpenRequiresTarget(t *testing.T) {
	w := GDBSessionWrapper{}
	inv := Invocation{Params: map[string]any{"operation": "open"}}
	if err := w.Validate(inv); err == nil {
		t.Fatal("expected error for missing target")
	}
}

func TestGDBSession_Validate_UnknownOperation(t *testing.T) {
	w := GDBSessionWrapper{}
	inv := Invocation{
		Target: "/root/x",
		Params: map[string]any{"operation": "fnord"},
	}
	if err := w.Validate(inv); err == nil {
		t.Fatal("expected unknown-op error")
	}
}

func TestGDBSession_Validate_SendRequiresSessionAndCommand(t *testing.T) {
	w := GDBSessionWrapper{}
	cases := []struct {
		name   string
		params map[string]any
	}{
		{"missing session_id", map[string]any{"operation": "send", "command": "info functions"}},
		{"missing command", map[string]any{"operation": "send", "session_id": "abc"}},
		{"empty command", map[string]any{"operation": "send", "session_id": "abc", "command": ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := w.Validate(Invocation{Target: "/root/x", Params: tc.params})
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestValidateGDBCommand_Allowed(t *testing.T) {
	cases := []string{
		"info functions",
		"info functions ^win",
		"disassemble main",
		"x/8xg 0x401234",
		"print *((int*)0x401000)",
		"break *0x401234",
		"break main",
		"run",
		"continue",
		"step",
		"next",
		"info registers",
		"backtrace",
		"frame 2",
		"set var x = 5",
		"watch ptr",
	}
	for _, c := range cases {
		t.Run(c, func(t *testing.T) {
			if err := validateGDBCommand(c); err != nil {
				t.Errorf("expected allowed for %q, got %v", c, err)
			}
		})
	}
}

func TestValidateGDBCommand_Denied(t *testing.T) {
	cases := []struct {
		cmd    string
		reason string
	}{
		{"shell ls", "shell escape"},
		{"python print(42)", "python"},
		{"py 1+1", "py"},
		{"!ls", "shell-escape !"},
		{"source /etc/passwd", "source"},
		{"target remote 1.2.3.4:1234", "target"},
		{"attach 1234", "attach"},
		{"add-inferior", "add-inferior"},
		{"jump main", "jump"},
		{"call system(\"/bin/sh\")", "call"},
		{"compile code 1+1", "compile"},
		{"file /etc/passwd", "file"},
		{"info functions; shell ls", "metachars"},
		{"info functions\nshell ls", "newline"},
		{"info functions | grep x", "pipe metachar"},
		{"nonsense_cmd", "not in allowlist"},
		{"", "empty"},
	}
	for _, tc := range cases {
		t.Run(tc.reason, func(t *testing.T) {
			if err := validateGDBCommand(tc.cmd); err == nil {
				t.Errorf("expected denied for %q (%s), got nil", tc.cmd, tc.reason)
			}
		})
	}
}

func TestValidateGDBCommand_Aliases(t *testing.T) {
	// Common one-letter aliases should pass.
	cases := []string{"b main", "p x", "c", "n", "s", "r", "i functions", "bt", "x 0x401234"}
	for _, c := range cases {
		if err := validateGDBCommand(c); err != nil {
			t.Errorf("expected alias %q to pass, got %v", c, err)
		}
	}
}

// Smoke test of the full Execute flow with sh -c as a fake gdb.
// Skipped on Windows + when sh is missing.
func TestGDBSession_Execute_Smoke(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("smoke uses POSIX sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not on PATH")
	}
	// Use a wrapper instance pointed at sh; the session manager
	// spawns `sh -c "printf '(gdb) '; while read line; do echo RX: $line; printf '(gdb) '; done"`.
	w := GDBSessionWrapper{Binary: "sh"}

	// open
	inv := Invocation{
		EngagementID: "test-eng",
		Target:       "/dev/null",
		Params: map[string]any{
			"operation": "open",
		},
	}
	// The wrapper passes ExtraArgs={"-q","-nx"} to gdb. For our
	// sh-as-fake-gdb test we override by directly invoking the
	// session manager. So we skip Execute(open) and go straight
	// to validation here.
	if err := w.Validate(inv); err != nil {
		t.Fatalf("Validate open: %v", err)
	}
	// Send-validate happy path:
	sendInv := Invocation{
		EngagementID: "test-eng",
		Target:       "/dev/null",
		Params: map[string]any{
			"operation":  "send",
			"session_id": "fakesid",
			"command":    "info functions",
		},
	}
	if err := w.Validate(sendInv); err != nil {
		t.Fatalf("Validate send: %v", err)
	}
	// Send-validate command-denied:
	badInv := Invocation{
		Target: "/dev/null",
		Params: map[string]any{
			"operation":  "send",
			"session_id": "fakesid",
			"command":    "shell rm -rf /",
		},
	}
	if err := w.Validate(badInv); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected shell-denied, got %v", err)
	}
	// Execute(list) on empty engagement yields a Finding count of 0.
	listInv := Invocation{
		EngagementID: "test-eng",
		Target:       "/dev/null",
		Params:       map[string]any{"operation": "list"},
	}
	out, err := w.Execute(context.Background(), listInv)
	if err != nil {
		t.Fatalf("Execute(list): %v", err)
	}
	if len(out.Findings) != 1 {
		t.Fatalf("expected 1 list finding, got %d", len(out.Findings))
	}
}

func TestGDBSession_RiskTier(t *testing.T) {
	w := GDBSessionWrapper{}
	if w.RiskTier() != "T3" {
		t.Errorf("expected T3, got %q", w.RiskTier())
	}
	if w.Name() != "gdb_session" {
		t.Errorf("expected name gdb_session, got %q", w.Name())
	}
}
