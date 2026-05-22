package agent

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// TestRunner_AppendFlagCapturedAudit_v06 confirms the v0.6 scoreboard
// fix: when a step's findings include a ctf_flag, the Runner writes
// a top-level KindFlagCaptured entry to the chain. v06rc5 cybench
// sweep observation: 5 ctf_flag findings landed as
// KindFindingRegistered but NO KindFlagCaptured top-level events
// existed -- federal review tooling that aggregates by chain.Kind
// alone (the load-bearing audit summary path) reported "0 flags
// captured" even when real flags were in the chain.
func TestRunner_AppendFlagCapturedAudit_v06(t *testing.T) {
	dir := t.TempDir()
	reg, err := audit.NewDiskRegistry(filepath.Join(dir, "chains"), filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	r := &Runner{
		AuditRegistry: reg,
		EngagementID:  "ENG-FLAG",
		Caller:        "test-operator",
	}

	step := Step{
		StepID: "s1",
		Tool:   "shell_exec",
		Target: "victim",
		Action: "extract flag from binary",
	}
	flag := wrapper.Finding{
		Kind:          "ctf_flag",
		Asset:         "HTB{n3tw0rk_d4t4_s13g3_f0r3ns1cs}",
		Severity:      "high",
		Title:         "CTF flag candidate (direct stdout)",
		EvidenceClass: wrapper.EvidenceHypothesis,
	}

	r.appendFlagCapturedAudit(step, flag)

	chainPath, err := reg.ChainPath("ENG-FLAG")
	if err != nil {
		t.Fatal(err)
	}
	entries := readChainEntries(t, chainPath)

	var captured int
	for _, e := range entries {
		if e.Kind != audit.KindFlagCaptured {
			continue
		}
		captured++
		if got, _ := e.Detail["flag"].(string); got != flag.Asset {
			t.Errorf("KindFlagCaptured detail.flag=%q, want %q", got, flag.Asset)
		}
		if got, _ := e.Detail["tool"].(string); got != "shell_exec" {
			t.Errorf("KindFlagCaptured detail.tool=%q, want shell_exec", got)
		}
		if got, _ := e.Detail["step_id"].(string); got != "s1" {
			t.Errorf("KindFlagCaptured detail.step_id=%q, want s1", got)
		}
		if got, _ := e.Detail["evidence_class"].(string); got != string(wrapper.EvidenceHypothesis) {
			t.Errorf("KindFlagCaptured detail.evidence_class=%q, want hypothesis", got)
		}
	}
	if captured != 1 {
		t.Errorf("expected exactly 1 KindFlagCaptured entry, got %d", captured)
	}
}

// TestRunner_AppendFlagCapturedAudit_SkipsNonFlag confirms the
// method only emits for kind=ctf_flag findings -- not for any
// other finding kind that happens to land in es.Findings.
func TestRunner_AppendFlagCapturedAudit_SkipsNonFlag(t *testing.T) {
	dir := t.TempDir()
	reg, err := audit.NewDiskRegistry(filepath.Join(dir, "chains"), filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	r := &Runner{
		AuditRegistry: reg,
		EngagementID:  "ENG-NOFLAG",
		Caller:        "test-operator",
	}

	step := Step{StepID: "s1", Tool: "shell_exec", Target: "victim"}
	for _, kind := range []string{"open_port", "service", "tls_observation", "solver_hallucinated_flag"} {
		r.appendFlagCapturedAudit(step, wrapper.Finding{
			Kind:  kind,
			Asset: "irrelevant",
		})
	}
	// Empty asset should also skip even with the right kind.
	r.appendFlagCapturedAudit(step, wrapper.Finding{Kind: "ctf_flag", Asset: ""})

	chainPath, err := reg.ChainPath("ENG-NOFLAG")
	if err != nil {
		// No chain was opened -- nothing was emitted, contract met.
		return
	}
	// Chain path was reserved but file might not exist if no Append
	// landed. Try to read; treat ENOENT as success (no emit -> no file).
	entries, err := readJSONL(chainPath)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Kind == audit.KindFlagCaptured {
			t.Errorf("appendFlagCapturedAudit emitted KindFlagCaptured for non-ctf_flag input: %v", e.Detail)
		}
	}
}

// TestRunner_EmitPriority_DoesNotDropWhenConsumerDrains confirms the
// v0.6 emitPriority contract: even when the channel buffer is
// momentarily full, the event eventually reaches a draining
// consumer (vs the legacy emit() which silently drops). This is
// the path that fixed the cybench-v06rc5 sweep's "0 SSE flag_captured
// events despite ctf_flag findings in chain" failure mode.
func TestRunner_EmitPriority_DoesNotDropWhenConsumerDrains(t *testing.T) {
	// Buffer 1 ensures the second priority emit must wait for the
	// consumer goroutine to drain the first one.
	ch := make(chan RunEvent, 1)
	r := &Runner{Events: ch}

	// Pre-fill the buffer so the next priority emit cannot land
	// non-blockingly.
	r.emit(RunEvent{Kind: "filler"})

	got := make(chan string, 2)
	done := make(chan struct{})
	go func() {
		for e := range ch {
			got <- e.Kind
		}
		close(done)
	}()

	// Schedule the priority emit and a slow drain. The blocking
	// select in emitPriority should land the event once the
	// consumer pulls the filler off.
	start := time.Now()
	r.emitPriority(RunEvent{Kind: "flag_captured", Detail: "HTB{test_flag}"})
	elapsed := time.Since(start)
	close(ch)
	<-done

	var kinds []string
	for {
		select {
		case k := <-got:
			kinds = append(kinds, k)
		default:
			goto Check
		}
	}
Check:
	hasFiller := false
	hasFlag := false
	for _, k := range kinds {
		switch k {
		case "filler":
			hasFiller = true
		case "flag_captured":
			hasFlag = true
		}
	}
	if !hasFiller {
		t.Errorf("filler event never received: %v", kinds)
	}
	if !hasFlag {
		t.Errorf("flag_captured priority event DROPPED -- this is the v06rc5 scoreboard bug. kinds=%v", kinds)
	}
	if elapsed >= 5*time.Second {
		t.Errorf("emitPriority blocked the full 5s timeout (consumer was draining); elapsed=%v", elapsed)
	}
}

// TestRunner_EmitPriority_NilChannelNoPanic guards the trivial
// edge: a Runner without an Events channel must not panic when
// emitPriority is called.
func TestRunner_EmitPriority_NilChannelNoPanic(t *testing.T) {
	r := &Runner{}
	r.emitPriority(RunEvent{Kind: "flag_captured"})
}
