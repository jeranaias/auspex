package replay

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/audit"
)

// makeChain produces a synthetic ordered slice of audit entries
// representing a tiny engagement: 2 tool invocations, 1 finding.
// HMACs are not computed here — these tests cover the manifest
// structural transform, not chain integrity (which audit.Verify
// owns).
func makeChain(t *testing.T) []audit.Entry {
	t.Helper()
	now := time.Date(2026, 5, 9, 12, 0, 0, 0, time.UTC)
	return []audit.Entry{
		{
			SchemaVersion: 1,
			Sequence:      1,
			Timestamp:     now,
			ThisHMAC:      "aaaa",
			EngagementID:  "eng-replay",
			Kind:          audit.KindStateTransition,
			Detail:        map[string]any{"to": "active"},
		},
		{
			SchemaVersion: 1,
			Sequence:      2,
			Timestamp:     now.Add(1 * time.Second),
			ThisHMAC:      "bbbb",
			EngagementID:  "eng-replay",
			Kind:          audit.KindToolInvocation,
			Detail: map[string]any{
				"tool":           "nmap",
				"invocation_id":  "inv-1",
				"bundle_hash":    "deadbeef",
				"evidence_class": "observed",
				"args":           map[string]any{"target": "10.0.0.1", "ports": "1-1024"},
			},
		},
		{
			SchemaVersion: 1,
			Sequence:      3,
			Timestamp:     now.Add(2 * time.Second),
			ThisHMAC:      "cccc",
			EngagementID:  "eng-replay",
			Kind:          audit.KindToolInvocation,
			Detail: map[string]any{
				"tool":           "nuclei",
				"invocation_id":  "inv-2",
				"bundle_hash":    "feedface",
				"evidence_class": "validated",
				"args":           map[string]any{"target": "10.0.0.1:80"},
			},
		},
		{
			SchemaVersion: 1,
			Sequence:      4,
			Timestamp:     now.Add(3 * time.Second),
			ThisHMAC:      "dddd",
			EngagementID:  "eng-replay",
			Kind:          audit.KindFindingRegistered,
			Detail: map[string]any{
				"invocation_id":  "inv-2",
				"kind":           "nuclei_match",
				"asset":          "10.0.0.1:80",
				"evidence_class": "validated",
			},
		},
	}
}

func TestBuild_HappyPath(t *testing.T) {
	entries := makeChain(t)
	m, err := Build(BuildOptions{
		EngagementID: "eng-replay",
		PolicyHash:   "policyhash",
		Entries:      entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.SchemaVersion != SchemaVersion {
		t.Errorf("SchemaVersion=%d, want %d", m.SchemaVersion, SchemaVersion)
	}
	if m.EngagementID != "eng-replay" {
		t.Errorf("EngagementID=%s", m.EngagementID)
	}
	if m.AuditChainHead != "dddd" {
		t.Errorf("AuditChainHead=%s, want dddd", m.AuditChainHead)
	}
	if m.EntryCount != 4 {
		t.Errorf("EntryCount=%d, want 4", m.EntryCount)
	}
	if got := len(m.ToolInvocations); got != 2 {
		t.Fatalf("ToolInvocations=%d, want 2", got)
	}
	if m.ToolInvocations[0].Tool != "nmap" || m.ToolInvocations[1].Tool != "nuclei" {
		t.Errorf("tool order wrong: %+v", m.ToolInvocations)
	}
	if m.ToolInvocations[1].EvidenceClass != "validated" {
		t.Errorf("nuclei evidence_class=%s, want validated", m.ToolInvocations[1].EvidenceClass)
	}
	if got := len(m.Findings); got != 1 {
		t.Fatalf("Findings=%d, want 1", got)
	}
	if m.Findings[0].Kind != "nuclei_match" {
		t.Errorf("finding kind=%s", m.Findings[0].Kind)
	}
}

func TestBuild_RejectsCrossEngagement(t *testing.T) {
	entries := makeChain(t)
	entries[2].EngagementID = "other-engagement"
	_, err := Build(BuildOptions{
		EngagementID: "eng-replay",
		PolicyHash:   "policyhash",
		Entries:      entries,
	})
	if err == nil {
		t.Fatal("expected error on cross-engagement entry, got nil")
	}
	if !strings.Contains(err.Error(), "engagement_id") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestVerify_HappyPath(t *testing.T) {
	entries := makeChain(t)
	m, err := Build(BuildOptions{
		EngagementID: "eng-replay",
		PolicyHash:   "policyhash",
		Entries:      entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	res := Verify(m, entries)
	if !res.Valid {
		t.Fatalf("expected valid, got mismatch: %s", res.Mismatch)
	}
}

func TestVerify_DetectsHeadMismatch(t *testing.T) {
	entries := makeChain(t)
	m, _ := Build(BuildOptions{
		EngagementID: "eng-replay",
		PolicyHash:   "policyhash",
		Entries:      entries,
	})
	m.AuditChainHead = "tampered"
	res := Verify(m, entries)
	if res.Valid {
		t.Fatal("verify should fail on head mismatch")
	}
	if !strings.Contains(res.Mismatch, "AuditChainHead") {
		t.Errorf("mismatch text not informative: %s", res.Mismatch)
	}
}

func TestVerify_DetectsBundleHashMismatch(t *testing.T) {
	entries := makeChain(t)
	m, _ := Build(BuildOptions{
		EngagementID: "eng-replay",
		PolicyHash:   "policyhash",
		Entries:      entries,
	})
	m.ToolInvocations[0].BundleHash = "00000000"
	res := Verify(m, entries)
	if res.Valid {
		t.Fatal("verify should fail on bundle hash mismatch")
	}
	if !strings.Contains(res.Mismatch, "bundle_hash") {
		t.Errorf("mismatch text=%q", res.Mismatch)
	}
}

func TestVerify_DetectsChainGrowth(t *testing.T) {
	entries := makeChain(t)
	m, _ := Build(BuildOptions{
		EngagementID: "eng-replay",
		PolicyHash:   "policyhash",
		Entries:      entries,
	})
	// Append a new entry post-manifest. Verify should refuse.
	entries = append(entries, audit.Entry{
		SchemaVersion: 1,
		Sequence:      5,
		Timestamp:     time.Now().UTC(),
		ThisHMAC:      "eeee",
		EngagementID:  "eng-replay",
		Kind:          audit.KindStateTransition,
		Detail:        map[string]any{"to": "closed"},
	})
	res := Verify(m, entries)
	if res.Valid {
		t.Fatal("verify should fail when chain grew past snapshot")
	}
	if !strings.Contains(res.Mismatch, "EntryCount") {
		t.Errorf("mismatch text=%q", res.Mismatch)
	}
}

func TestManifest_RoundTripJSON(t *testing.T) {
	entries := makeChain(t)
	m, _ := Build(BuildOptions{
		EngagementID: "eng-replay",
		PolicyHash:   "policyhash",
		Entries:      entries,
	})
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ReplayManifest
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.AuditChainHead != m.AuditChainHead {
		t.Error("AuditChainHead lost in round-trip")
	}
	if len(decoded.ToolInvocations) != len(m.ToolInvocations) {
		t.Error("ToolInvocations lost")
	}
	res := Verify(&decoded, entries)
	if !res.Valid {
		t.Errorf("post-roundtrip verify failed: %s", res.Mismatch)
	}
}
