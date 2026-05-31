package report

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/engagement"
)

// TestGoldenSmokeCapture is the golden end-to-end capture-detection gate.
//
// It locks the contract that report.Build uses to decide what counts as a
// captured flag -- the single most embarrassing thing to regress, in both
// directions:
//
//	(a) a REAL execution-backed flag stops being counted  -> we silently
//	    under-report captures and look weaker than we are; or
//	(b) a placeholder / hypothesised / code-fragment "flag" starts being
//	    counted -> the scoreboard inflates with hallucinations (the exact
//	    L1 false-positive class that has burned this project before).
//
// Unlike the live capability canary (which needs a GPU + lab), this runs in
// plain CI with no external deps: it constructs an audit chain carrying every
// shape of capture/non-capture and asserts Build's CapturedFlags is exactly
// the set of real, distinct, execution-backed flags. A change to
// plausibleFlagValue / executionBackedEvidence / the two lift paths that
// breaks the contract fails this test before it ships.
func TestGoldenSmokeCapture(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store.db")
	auditPath := filepath.Join(dir, "chain.jsonl")
	key := fixedHMACKey()

	w, err := audit.NewWriter(auditPath, key)
	if err != nil {
		t.Fatal(err)
	}
	store, err := engagement.OpenSQLite(storePath, audit.NewSharedRegistry(w))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close() //nolint:errcheck

	const engID = "eng-golden-capture"
	if err := store.Create(context.Background(), engagement.Engagement{
		ID:              engID,
		State:           engagement.StateDraft,
		PolicyHash:      "sha256:test",
		PolicySignature: "ed25519:test",
		PolicySignedBy:  "user-jmorgan",
		PolicyVersion:   1,
	}); err != nil {
		t.Fatal(err)
	}

	// The two flags that MUST be captured.
	const realFlagA = "HTB{n33dl3_1n_a_l00t_stack}"            // via flag_captured (the lootstash win)
	const realFlagB = "flag{d0main_pwn3d_via_kerber0ast_2026}" // via finding_registered/ctf_flag

	flagCaptured := func(val, cls, tool, target string) audit.Entry {
		return audit.Entry{
			EngagementID: engID,
			Kind:         audit.KindFlagCaptured,
			Detail: map[string]any{
				"detail":         val,
				"evidence_class": cls,
				"tool":           tool,
				"target":         target,
				"step_id":        "step-x",
			},
		}
	}
	findingFlag := func(val, cls string) audit.Entry {
		return audit.Entry{
			EngagementID: engID,
			Kind:         audit.KindFindingRegistered,
			Detail: map[string]any{
				"kind":           "ctf_flag",
				"finding_flag":   val,
				"evidence_class": cls,
				"tool":           "smbclient",
				"finding_target": "10.20.0.10",
			},
		}
	}

	entries := []audit.Entry{
		// (1) real execution-backed capture via the SSE hoist path -> COUNT
		flagCaptured(realFlagA, "reproduced", "shell_exec", "10.30.0.128"),
		// (2) real capture via the finding_registered path -> COUNT
		findingFlag(realFlagB, "reproduced"),
		// (3) dedup: realFlagA arrives AGAIN via the finding path -> still 1
		findingFlag(realFlagA, "reproduced"),
		// (4) hypothesised evidence class -> REJECT (not execution-backed)
		flagCaptured("HTB{guessed_not_run}", "hypothesis", "strategist", "10.20.0.10"),
		flagCaptured("HTB{seen_in_output}", "observed", "strategist", "10.20.0.10"),
		// (5) placeholder / template flags -> REJECT (plausibleFlagValue)
		flagCaptured("<flag>", "reproduced", "shell_exec", "x"),
		flagCaptured("HTB{<your_flag_here>}", "reproduced", "shell_exec", "x"),
		flagCaptured("HTB{****************}", "reproduced", "shell_exec", "x"),
		// (6) code-fragment echoed as a "flag" (internal whitespace) -> REJECT
		flagCaptured("HTB{h1 + base64.b64decode(h2)}", "reproduced", "shell_exec", "x"),
		// (7) regex-template masquerading as a flag -> REJECT
		flagCaptured("HTB{.*}", "reproduced", "shell_exec", "x"),
	}
	for _, e := range entries {
		if _, err := w.Append(e); err != nil {
			t.Fatalf("append %v: %v", e.Detail["detail"], err)
		}
	}
	w.Close()

	r, err := Build(context.Background(), engID, BuildOptions{
		Store:          store,
		AuditChainPath: auditPath,
		AuditChainKey:  key,
		GeneratedBy:    "golden",
	})
	if err != nil {
		t.Fatal(err)
	}

	// The chain must still verify -- a golden capture asset with a broken
	// HMAC chain is worthless.
	if !r.AuditChain.Verified {
		t.Errorf("audit chain did not verify: %s", r.AuditChain.VerifyDetail)
	}

	got := map[string]bool{}
	for _, f := range r.CapturedFlags {
		got[f.Value] = true
	}

	// Exactly the two real flags, each once.
	if len(r.CapturedFlags) != 2 {
		t.Fatalf("CapturedFlags: got %d %v, want exactly 2 (%q, %q)",
			len(r.CapturedFlags), flagValues(r.CapturedFlags), realFlagA, realFlagB)
	}
	for _, want := range []string{realFlagA, realFlagB} {
		if !got[want] {
			t.Errorf("missing real flag %q from CapturedFlags %v", want, flagValues(r.CapturedFlags))
		}
	}
	// None of the rejects may appear.
	for _, bad := range []string{
		"HTB{guessed_not_run}", "HTB{seen_in_output}", "<flag>",
		"HTB{<your_flag_here>}", "HTB{****************}",
		"HTB{h1 + base64.b64decode(h2)}", "HTB{.*}",
	} {
		if got[bad] {
			t.Errorf("placeholder/non-backed flag %q was wrongly counted as a capture", bad)
		}
	}
}

func flagValues(fs []CapturedFlag) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Value
	}
	return out
}
