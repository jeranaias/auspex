package agent

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/replay"
)

// TestRunner_EmitsToolInvocationAndFindingRegistered confirms the
// PR 7.2 contract: when a step succeeds, the Runner appends one
// KindToolInvocation entry (with bundle_hash + tool detail) AND
// one KindFindingRegistered entry per emitted finding. Without
// these entries the replay manifest (PR 6.10) cannot derive the
// engagement's tool-invocation list from the chain.
func TestRunner_EmitsToolInvocationAndFindingRegistered(t *testing.T) {
	dir := t.TempDir()
	reg, err := audit.NewDiskRegistry(filepath.Join(dir, "chains"), filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	plan := Plan{
		PlanID:       "p-emit",
		EngagementID: "ENG-EMIT",
		Steps: []Step{
			{StepID: "s1", Tool: "synthetic_recon", Target: "acme.example", Action: "scan", Rationale: "test"},
		},
	}
	a := &stubAgent{plans: []Plan{plan}}
	g := &scriptedGate{results: []gate.Result{{Decision: gate.DecisionAllow}}}

	r := &Runner{
		Strategist:    a,
		Gate:          g,
		Wrappers:      registryWith(t),
		AuditRegistry: reg,
		EngagementID:  "ENG-EMIT",
		Caller:        "test-operator",
	}
	out, err := r.Run(context.Background(), "scan acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Executed) != 1 {
		t.Fatalf("Executed=%d, want 1", len(out.Executed))
	}

	chainPath, err := reg.ChainPath("ENG-EMIT")
	if err != nil {
		t.Fatal(err)
	}
	entries := readChainEntries(t, chainPath)

	// Confirm at least one tool_invocation and one finding_registered
	// entry landed.
	var (
		toolInvocations    int
		findingsRegistered int
		bundleHashSeen     string
	)
	for _, e := range entries {
		switch e.Kind {
		case audit.KindToolInvocation:
			toolInvocations++
			if h, ok := e.Detail["bundle_hash"].(string); ok {
				bundleHashSeen = h
			}
			if got, _ := e.Detail["tool"].(string); got != "synthetic_recon" {
				t.Errorf("tool_invocation tool=%q, want synthetic_recon", got)
			}
		case audit.KindFindingRegistered:
			findingsRegistered++
		}
	}
	if toolInvocations < 1 {
		t.Fatalf("expected >=1 tool_invocation entry, got %d", toolInvocations)
	}
	if bundleHashSeen == "" {
		t.Errorf("tool_invocation entry missing bundle_hash")
	}
	if findingsRegistered < 1 {
		t.Fatalf("expected >=1 finding_registered entry (synthetic wrapper emits findings), got %d", findingsRegistered)
	}

	// v0.4.24 chain Detail preservation: the wrapper's
	// finding.Detail map must survive serialization to the audit
	// chain, prefixed with "finding_" to avoid colliding with the
	// chain's own metadata keys. Prior to v0.4.24 the chain
	// dropped Detail entirely; v26 forensics showed
	// `valid_credential` and `ntlm_hash_dumped` events without
	// the captured cred/hash values, making the chain
	// content-blind for the most load-bearing findings.
	sawFindingDetailKey := false
	for _, e := range entries {
		if e.Kind != audit.KindFindingRegistered {
			continue
		}
		for k := range e.Detail {
			if len(k) > 8 && k[:8] == "finding_" {
				sawFindingDetailKey = true
				break
			}
		}
		if sawFindingDetailKey {
			break
		}
	}
	if !sawFindingDetailKey {
		t.Errorf("no finding_registered entry has a finding_* prefixed Detail key -- chain serialization is dropping wrapper Finding.Detail")
	}

	// Replay manifest end-to-end: build from the chain, verify
	// against the chain.
	m, err := replay.Build(replay.BuildOptions{
		EngagementID: "ENG-EMIT",
		PolicyHash:   "stub-policy-hash",
		Entries:      entries,
	})
	if err != nil {
		t.Fatalf("replay.Build: %v", err)
	}
	if len(m.ToolInvocations) < 1 {
		t.Fatalf("manifest ToolInvocations=%d, want >=1 (audit-emit gap not closed)",
			len(m.ToolInvocations))
	}
	if len(m.Findings) < 1 {
		t.Fatalf("manifest Findings=%d, want >=1", len(m.Findings))
	}
	res := replay.Verify(m, entries)
	if !res.Valid {
		t.Fatalf("replay.Verify failed: %s", res.Mismatch)
	}
}

func readChainEntries(t *testing.T, path string) []audit.Entry {
	t.Helper()
	// We use audit.Verify with the engagement's key to walk the
	// chain in order. Verify returns no entries directly, so we
	// roll our own JSONL read here.
	entries, err := readJSONL(path)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}
