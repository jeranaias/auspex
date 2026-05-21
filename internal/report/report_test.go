package report

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// fixedHMACKey returns a deterministic 32-byte HMAC key for tests.
func fixedHMACKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 100)
	}
	return k
}

// setupHarness creates an engagement, walks transitions, runs the synthetic
// wrapper twice, and returns the paths needed to build a report.
type harness struct {
	StorePath    string
	AuditPath    string
	AuditKey     []byte
	EvidenceRoot string
	EngagementID string
}

func setup(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	storePath := filepath.Join(dir, "store.db")
	auditPath := filepath.Join(dir, "chain.jsonl")
	evidenceRoot := filepath.Join(dir, "evidence")

	auditKey := fixedHMACKey()
	auditWriter, err := audit.NewWriter(auditPath, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auditWriter.Close() })

	store, err := engagement.OpenSQLite(storePath, audit.NewSharedRegistry(auditWriter))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	engID := "eng-2026-0517-test"
	if err := store.Create(context.Background(), engagement.Engagement{
		ID:              engID,
		PolicyHash:      "sha256:test",
		PolicySignature: "ed25519:test",
		PolicySignedBy:  "user-jmorgan",
		PolicyVersion:   1,
	}); err != nil {
		t.Fatal(err)
	}

	// Walk transitions
	for _, tt := range []struct {
		to     engagement.State
		actor  string
		reason string
	}{
		{engagement.StateAuthorized, "user-jdoe", ""},
		{engagement.StateActive, "user-jdoe", ""},
		{engagement.StatePaused, "user-jmorgan", "blue team sweep"},
		{engagement.StateActive, "user-jmorgan", ""},
		{engagement.StateClosed, "user-jdoe", "engagement complete"},
	} {
		if _, err := store.Transition(context.Background(), engagement.Transition{
			EngagementID: engID,
			To:           tt.to,
			Actor:        tt.actor,
			Reason:       tt.reason,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Run the synthetic wrapper twice; write evidence
	for i, target := range []string{"acme.example", "app.acme.example"} {
		_ = i
		invID := "inv-test-" + target
		evDir := filepath.Join(evidenceRoot, engID, invID)

		w := wrapper.SyntheticReconWrapper{}
		inv := wrapper.Invocation{
			EngagementID: engID,
			InvocationID: invID,
			Target:       target,
			Operator:     "user-jmorgan",
			EvidenceDir:  evDir,
		}
		out, err := w.Execute(context.Background(), inv)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := wrapper.WriteEvidence(evDir, inv, out, "synthetic_recon")
		if err != nil {
			t.Fatal(err)
		}

		// Audit the invocation
		_, _ = auditWriter.Append(audit.Entry{
			EngagementID: engID,
			Kind:         audit.KindToolInvocation,
			Stage:        audit.StageRecord,
			Outcome:      audit.OutcomeRecord,
			Detail: map[string]any{
				"tool":          "synthetic_recon",
				"target":        target,
				"invocation_id": invID,
				"exit_code":     out.ExitCode,
				"finding_count": len(out.Findings),
				"bundle_hash":   manifest.BundleHash,
				"evidence_dir":  evDir,
			},
		})
	}

	// Append a refusal entry
	_, _ = auditWriter.Append(audit.Entry{
		EngagementID: engID,
		Kind:         audit.KindCheckResult,
		Stage:        audit.StageAdmission,
		Check:        "OOSAddressCheck",
		Outcome:      audit.OutcomeRefuse,
		Detail: map[string]any{
			"target": "10.10.0.42",
			"reason": "OOS_NETWORK_REFUSAL",
		},
	})

	// Force flush writes
	auditWriter.Close()

	return &harness{
		StorePath:    storePath,
		AuditPath:    auditPath,
		AuditKey:     auditKey,
		EvidenceRoot: evidenceRoot,
		EngagementID: engID,
	}
}

func TestBuild_FullReport(t *testing.T) {
	h := setup(t)

	store, err := engagement.OpenSQLite(h.StorePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close() //nolint:errcheck

	r, err := Build(context.Background(), h.EngagementID, BuildOptions{
		Store:          store,
		AuditChainPath: h.AuditPath,
		AuditChainKey:  h.AuditKey,
		EvidenceRoot:   h.EvidenceRoot,
		GeneratedBy:    "user-jmorgan",
	})
	if err != nil {
		t.Fatal(err)
	}

	if r.Engagement.ID != h.EngagementID {
		t.Errorf("Engagement.ID: got %s, want %s", r.Engagement.ID, h.EngagementID)
	}
	if r.Engagement.State != "closed" {
		t.Errorf("Engagement.State: got %s, want closed", r.Engagement.State)
	}
	if len(r.StateTimeline) != 5 {
		t.Errorf("StateTimeline length: got %d, want 5 (transitions)", len(r.StateTimeline))
	}
	if r.GateActivity.RefuseCount != 1 {
		t.Errorf("RefuseCount: got %d, want 1", r.GateActivity.RefuseCount)
	}
	if len(r.Invocations) != 2 {
		t.Errorf("Invocations: got %d, want 2", len(r.Invocations))
	}
	// 4 findings per invocation × 2 invocations = 8
	if len(r.Findings) != 8 {
		t.Errorf("Findings: got %d, want 8", len(r.Findings))
	}
	if !r.AuditChain.Verified {
		t.Errorf("AuditChain.Verified: false; detail=%s", r.AuditChain.VerifyDetail)
	}
	if r.GeneratedBy != "user-jmorgan" {
		t.Errorf("GeneratedBy: got %q", r.GeneratedBy)
	}
}

func TestBuild_NoAuditChain(t *testing.T) {
	h := setup(t)
	store, _ := engagement.OpenSQLite(h.StorePath, nil)
	defer store.Close() //nolint:errcheck

	r, err := Build(context.Background(), h.EngagementID, BuildOptions{
		Store: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	// No audit, no transitions, no invocations
	if len(r.StateTimeline) != 0 {
		t.Errorf("StateTimeline should be empty without audit; got %d", len(r.StateTimeline))
	}
	if r.AuditChain.Path != "" {
		t.Errorf("AuditChain.Path should be empty; got %s", r.AuditChain.Path)
	}
}

func TestBuild_MissingEngagementError(t *testing.T) {
	dir := t.TempDir()
	store, _ := engagement.OpenSQLite(filepath.Join(dir, "store.db"), nil)
	defer store.Close() //nolint:errcheck

	_, err := Build(context.Background(), "nonexistent", BuildOptions{Store: store})
	if err == nil {
		t.Fatal("expected error on missing engagement")
	}
}

func TestRenderMarkdown_ContainsKeySections(t *testing.T) {
	h := setup(t)
	store, _ := engagement.OpenSQLite(h.StorePath, nil)
	defer store.Close() //nolint:errcheck

	r, _ := Build(context.Background(), h.EngagementID, BuildOptions{
		Store:          store,
		AuditChainPath: h.AuditPath,
		AuditChainKey:  h.AuditKey,
		EvidenceRoot:   h.EvidenceRoot,
		GeneratedBy:    "user-jmorgan",
	})

	md, err := RenderMarkdown(r)
	if err != nil {
		t.Fatal(err)
	}
	out := string(md)

	required := []string{
		"# Engagement Report",
		"## Engagement",
		"## State timeline",
		"## Gate activity",
		"## Tool invocations",
		"## Findings",
		"## Audit chain",
		h.EngagementID,
		"closed",
		"OOSAddressCheck",
		"synthetic_recon",
		"acme.example",
	}
	for _, s := range required {
		if !strings.Contains(out, s) {
			t.Errorf("Markdown missing %q", s)
		}
	}
}

func TestRenderHTML_SelfContained(t *testing.T) {
	h := setup(t)
	store, _ := engagement.OpenSQLite(h.StorePath, nil)
	defer store.Close() //nolint:errcheck

	r, _ := Build(context.Background(), h.EngagementID, BuildOptions{
		Store:          store,
		AuditChainPath: h.AuditPath,
		AuditChainKey:  h.AuditKey,
		EvidenceRoot:   h.EvidenceRoot,
		GeneratedBy:    "user-jmorgan",
	})

	htmlBytes, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	out := string(htmlBytes)

	required := []string{
		"<!DOCTYPE html>",
		"<title>Engagement Report",
		"<style>", // CSS embedded
		"</style>",
		"<h1>Engagement Report</h1>",
		"<h2>Engagement</h2>",
		"<h2>State Timeline</h2>",
		"<h2>Gate Activity</h2>",
		h.EngagementID,
		"OOSAddressCheck",
		"synthetic_recon",
	}
	for _, s := range required {
		if !strings.Contains(out, s) {
			t.Errorf("HTML missing %q", s)
		}
	}

	// HTML must escape user-supplied content (no raw < > in unsafe places)
	if strings.Contains(out, "<script>") {
		t.Error("HTML contains unexpected <script> tag (XSS risk)")
	}
}

func TestRenderHTML_HandlesEmptyChain(t *testing.T) {
	h := setup(t)
	store, _ := engagement.OpenSQLite(h.StorePath, nil)
	defer store.Close() //nolint:errcheck

	r, _ := Build(context.Background(), h.EngagementID, BuildOptions{
		Store: store,
	})

	htmlBytes, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), "No audit chain configured") {
		t.Error("HTML should note absence of audit chain")
	}
}

func TestBuild_GeneratedAtRecent(t *testing.T) {
	h := setup(t)
	store, _ := engagement.OpenSQLite(h.StorePath, nil)
	defer store.Close() //nolint:errcheck

	before := time.Now().UTC()
	r, _ := Build(context.Background(), h.EngagementID, BuildOptions{
		Store: store,
	})
	after := time.Now().UTC()

	if r.GeneratedAt.Before(before.Add(-time.Second)) || r.GeneratedAt.After(after.Add(time.Second)) {
		t.Errorf("GeneratedAt out of expected range: got %v, before=%v, after=%v",
			r.GeneratedAt, before, after)
	}
}

func TestRenderMarkdown_EscapesPipes(t *testing.T) {
	r := &Report{
		SchemaVersion: 1,
		Engagement: EngagementSummary{
			ID:    "test|with|pipes",
			State: "closed",
		},
		StateTimeline: []StateTransition{{
			Sequence:  1,
			From:      "draft",
			To:        "active",
			Actor:     "user|with|pipes",
			Reason:    "no | reason",
			Timestamp: time.Now(),
		}},
	}
	md, err := RenderMarkdown(r)
	if err != nil {
		t.Fatal(err)
	}
	// Pipes should be escaped in table cells but the engagement-id row
	// outside tables can keep the raw pipes (it's a definition-list line).
	out := string(md)
	if strings.Contains(out, "user|with|pipes") {
		// Verify the offending cell appears escaped at least somewhere
		if !strings.Contains(out, `user\|with\|pipes`) {
			t.Errorf("table cell pipes not escaped:\n%s", out)
		}
	}
}

// Reserved
var _ = os.Stdout
