package session

import (
	"context"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakePromptScript launches a tiny shell loop that prints a prompt,
// reads one line, echoes back, and re-prints the prompt. Substitutes
// for gdb / r2 in unit tests so we don't need those binaries
// installed.
func fakePromptScript(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("session manager tests use POSIX sh for fake-prompt fixture")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	return `printf '(gdb) '; while IFS= read -r line; do echo "RX: $line"; printf '(gdb) '; done`
}

func TestManager_OpenSendClose(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not on PATH")
	}
	mgr := NewManager()
	defer mgr.CloseAll()

	prompt := regexp.MustCompile(`\(gdb\)\s*$`)
	sess, err := mgr.Open(context.Background(), OpenParams{
		Tool:        "gdb",
		Target:      "test-target",
		Binary:      "sh",
		ExtraArgs:   []string{"-c", fakePromptScript(t)},
		PromptRegex: prompt,
		InitTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if sess.ID == "" {
		t.Fatal("session ID empty")
	}

	out, err := mgr.Send(context.Background(), SendParams{
		SessionID: sess.ID,
		Command:   "info functions",
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if !strings.Contains(out, "RX: info functions") {
		t.Errorf("expected echoed command in output, got %q", out)
	}

	if err := mgr.Close(sess.ID); err != nil {
		t.Errorf("Close: %v", err)
	}
	// Idempotent close.
	if err := mgr.Close(sess.ID); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestManager_GetMissing(t *testing.T) {
	mgr := NewManager()
	_, err := mgr.Get("nope")
	if err == nil {
		t.Fatal("expected error for missing session")
	}
}

func TestManager_SendNoNewline(t *testing.T) {
	mgr := NewManager()
	_, err := mgr.Send(context.Background(), SendParams{
		SessionID: "anything",
		Command:   "with\nnewline",
	})
	if err == nil || !strings.Contains(err.Error(), "newlines") {
		t.Errorf("expected newline rejection, got %v", err)
	}
}

func TestManager_PerKeyCap(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not on PATH")
	}
	mgr := NewManager()
	defer mgr.CloseAll()
	mgr.maxPerKey = 2

	prompt := regexp.MustCompile(`\(gdb\)\s*$`)
	common := OpenParams{
		Tool:        "gdb",
		Target:      "same-target",
		Binary:      "sh",
		ExtraArgs:   []string{"-c", fakePromptScript(t)},
		PromptRegex: prompt,
		InitTimeout: 5 * time.Second,
	}
	s1, err := mgr.Open(context.Background(), common)
	if err != nil {
		t.Fatalf("Open #1: %v", err)
	}
	s2, err := mgr.Open(context.Background(), common)
	if err != nil {
		t.Fatalf("Open #2: %v", err)
	}
	_, err = mgr.Open(context.Background(), common)
	if err == nil {
		t.Fatal("expected per-key cap error on third Open")
	}
	if !strings.Contains(err.Error(), "per-key cap") {
		t.Errorf("expected per-key cap message, got %v", err)
	}
	_ = mgr.Close(s1.ID)
	_ = mgr.Close(s2.ID)
}

func TestManager_List_FiltersByEngagement(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not on PATH")
	}
	mgr := NewManager()
	defer mgr.CloseAll()
	prompt := regexp.MustCompile(`\(gdb\)\s*$`)
	s, err := mgr.Open(context.Background(), OpenParams{
		Tool:         "gdb",
		Target:       "/bin/ls",
		EngagementID: "eng-A",
		Binary:       "sh",
		ExtraArgs:    []string{"-c", fakePromptScript(t)},
		PromptRegex:  prompt,
		InitTimeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer mgr.Close(s.ID)
	all := mgr.List()
	if len(all) != 1 {
		t.Fatalf("expected 1 session, got %d", len(all))
	}
	if all[0].EngagementID != "eng-A" {
		t.Errorf("expected EngagementID=eng-A, got %q", all[0].EngagementID)
	}
}

func TestReadUntilPrompt_CapsBuffer(t *testing.T) {
	// Provide a reader of more bytes than maxBuf so we can confirm
	// the cap fires. Implementation reads byte-at-a-time so the
	// test feeds 300KB without a prompt.
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not on PATH")
	}
	mgr := NewManager()
	defer mgr.CloseAll()
	prompt := regexp.MustCompile(`<<<NEVER>>>$`)
	_, err := mgr.Open(context.Background(), OpenParams{
		Tool:        "yes",
		Target:      "",
		Binary:      "sh",
		ExtraArgs:   []string{"-c", "yes A"},
		PromptRegex: prompt,
		InitTimeout: 3 * time.Second,
	})
	// We expect Open to fail with either a buffer-cap or timeout
	// error, NOT a successful open (since the never-matching prompt
	// is impossible).
	if err == nil {
		t.Fatal("expected Open to fail when prompt never matches")
	}
}
