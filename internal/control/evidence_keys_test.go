package control

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/thornveil-ai/auspex/internal/evidence"
)

// TestCreateEngagement_GeneratesEvidenceKey confirms that when a
// Server holds an evidence.KeyRegistry, creating a new engagement
// generates a fresh per-engagement key, persists the reference on the
// engagement record, and surfaces it in the JSON response. PR 2.1
// will use the resolved key bytes to AES-GCM-encrypt evidence at
// rest; for now the lifecycle is the contract being verified.
func TestCreateEngagement_GeneratesEvidenceKey(t *testing.T) {
	keyDir := t.TempDir()
	reg, err := evidence.NewDiskKeyRegistry(filepath.Join(keyDir, "evidence-keys"))
	if err != nil {
		t.Fatalf("NewDiskKeyRegistry: %v", err)
	}

	h := setupHarnessWith(t, ServerConfig{EvidenceKeyRegistry: reg})

	resp, body := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status: got %d, body=%s", resp.StatusCode, body)
	}
	var eng EngagementResponse
	if err := json.Unmarshal(body, &eng); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if eng.EvidenceKeyRef == "" {
		t.Fatal("EvidenceKeyRef should be populated when a key registry is wired")
	}
	if eng.EvidenceKeyRef != eng.ID+".hex" {
		t.Errorf("EvidenceKeyRef = %q, want %q", eng.EvidenceKeyRef, eng.ID+".hex")
	}

	// Round-trip through the resolver to confirm the file is real.
	bytes, err := reg.Resolve(eng.EvidenceKeyRef)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(bytes) != 32 {
		t.Errorf("key length = %d, want 32", len(bytes))
	}

	// Re-creation in the same engagement is idempotent at the registry
	// level (the engagement create is rejected as duplicate, but the
	// key file should not have been rewritten).
	resp2, _ := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	if resp2.StatusCode != http.StatusConflict {
		t.Errorf("expected 409 on duplicate, got %d", resp2.StatusCode)
	}
	bytesAfter, err := reg.Resolve(eng.EvidenceKeyRef)
	if err != nil {
		t.Fatalf("Resolve after dup: %v", err)
	}
	if string(bytes) != string(bytesAfter) {
		t.Fatal("evidence key was rotated by a duplicate-create attempt")
	}
}

// TestCreateEngagement_NoKeyRegistryLeavesRefEmpty confirms the
// back-compat path: no registry → no ref. Tests and demos that don't
// configure evidence keys still work.
func TestCreateEngagement_NoKeyRegistryLeavesRefEmpty(t *testing.T) {
	h := setupHarness(t)
	resp, body := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status: got %d, body=%s", resp.StatusCode, body)
	}
	var eng EngagementResponse
	_ = json.Unmarshal(body, &eng)
	if eng.EvidenceKeyRef != "" {
		t.Errorf("EvidenceKeyRef should be empty without a registry, got %q",
			eng.EvidenceKeyRef)
	}
}
