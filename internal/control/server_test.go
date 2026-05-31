package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/commitment"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/policy"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// fixedKeypair returns a deterministic Ed25519 keypair for tests.
func fixedKeypair(seed byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	bytes := make([]byte, ed25519.SeedSize)
	for i := range bytes {
		bytes[i] = seed + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(bytes)
	return priv.Public().(ed25519.PublicKey), priv
}

// testHarness builds a Server + httptest server with a working engagement
// already created. Returns the test server URL, a valid bearer token, and
// the engagement ID.
type testHarness struct {
	URL           string
	Token         string
	EngagementID  string
	OperatorPriv  ed25519.PrivateKey
	OperatorPub   ed25519.PublicKey
	ApproverPub   ed25519.PublicKey
	ApproverPriv  ed25519.PrivateKey
	PolicyContent string
	// Server is exposed so persistent-gate-cache tests can simulate a
	// control-plane restart by clearing the in-memory cache and then
	// hitting /evaluate again -- the lazy-load path should rehydrate
	// from the engagement store's PolicyContent column.
	Server  *Server
	Cleanup func()
}

func setupHarness(t *testing.T) *testHarness {
	t.Helper()
	return setupHarnessWith(t, ServerConfig{})
}

// setupHarnessWith builds a Server with the supplied overrides merged
// into the default test config. Fields left zero on overrides keep the
// default test wiring (operator/approver keys, audit registry, etc.).
func setupHarnessWith(t *testing.T, overrides ServerConfig) *testHarness {
	t.Helper()
	dir := t.TempDir()

	// Operator + approver keys
	operatorPub, operatorPriv := fixedKeypair(1)
	approverPub, approverPriv := fixedKeypair(2)

	// Audit chain
	auditKey := make([]byte, 32)
	for i := range auditKey {
		auditKey[i] = byte(i + 100)
	}
	auditPath := filepath.Join(dir, "chain.jsonl")
	auditWriter, err := audit.NewWriter(auditPath, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auditWriter.Close() })
	auditReg := audit.NewSharedRegistry(auditWriter)

	// Engagement store
	store, err := engagement.OpenSQLite(filepath.Join(dir, "store.db"), auditReg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	// Compile + sign policy
	source := filepath.Join("..", "..", "internal", "policy", "testdata", "valid", "acme-external.yaml")
	doc, err := policy.ParseFile(source)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := policy.Compile(doc, policy.DefaultCompileOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.Sign(compiled, operatorPriv, policy.SignOptions{
		SignedBy: "user-jmorgan",
		SignedAt: time.Date(2026, 5, 8, 12, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	policyBytes, err := policy.CanonicalSignetPolicy(compiled)
	if err != nil {
		t.Fatal(err)
	}

	// Wrapper registry with synthetic recon
	registry := wrapper.NewRegistry()
	_ = registry.Register(wrapper.SyntheticReconWrapper{})

	cfg := ServerConfig{
		EngagementStore: store,
		AuditRegistry:   auditReg,
		OperatorPub:     operatorPub,
		ApproverKeys: map[string]ed25519.PublicKey{
			"user-jdoe": approverPub,
		},
		AuthTokens: map[string]string{
			"valid-token": "user-jmorgan",
		},
		WrapperRegistry: registry,
		EvidenceRoot:    filepath.Join(dir, "evidence"),
		Logger:          log.New(io.Discard, "", 0),
	}
	// Selective overrides: only non-zero fields on overrides win.
	if overrides.EvidenceKeyRegistry != nil {
		cfg.EvidenceKeyRegistry = overrides.EvidenceKeyRegistry
	}
	if overrides.AmendmentStore != nil {
		cfg.AmendmentStore = overrides.AmendmentStore
	}
	if overrides.LLMClient != nil {
		cfg.LLMClient = overrides.LLMClient
	}
	if overrides.RAGRetriever != nil {
		cfg.RAGRetriever = overrides.RAGRetriever
	}
	if overrides.RAGCorpusPath != "" {
		cfg.RAGCorpusPath = overrides.RAGCorpusPath
	}
	if overrides.RAGExcludeContains != nil {
		cfg.RAGExcludeContains = overrides.RAGExcludeContains
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &testHarness{
		URL:           ts.URL,
		Token:         "valid-token",
		EngagementID:  compiled.EngagementID,
		OperatorPriv:  operatorPriv,
		OperatorPub:   operatorPub,
		ApproverPub:   approverPub,
		ApproverPriv:  approverPriv,
		PolicyContent: string(policyBytes),
		Server:        srv,
	}
}

// clearGateCache drops the in-memory gate cache. Test-only helper for
// persistent-gate-cache scenarios: simulates a control-plane restart
// (the cache empties; the persisted policy_content must rebuild the
// gate via lookupGate's store-fallback path).
func (s *Server) clearGateCache() {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	s.gates = map[string]*gate.Gate{}
}

func (h *testHarness) do(t *testing.T, method, path string, body any) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		bodyReader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, h.URL+path, bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

// --- tests ---

func TestHealthz(t *testing.T) {
	h := setupHarness(t)
	h.Token = "" // healthz is public
	resp, body := h.do(t, "GET", "/healthz", nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status: got %d, want 200; body=%s", resp.StatusCode, body)
	}
	var hr HealthResponse
	_ = json.Unmarshal(body, &hr)
	if hr.Status != "ok" {
		t.Errorf("status: got %q, want ok", hr.Status)
	}
}

func TestVersion(t *testing.T) {
	h := setupHarness(t)
	h.Token = ""
	resp, body := h.do(t, "GET", "/v1/version", nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status: got %d", resp.StatusCode)
	}
	var v VersionResponse
	_ = json.Unmarshal(body, &v)
	if v.Version == "" {
		t.Error("Version not populated")
	}
}

func TestUnauthorizedRequestRejected(t *testing.T) {
	h := setupHarness(t)
	h.Token = "" // strip token
	resp, _ := h.do(t, "GET", "/v1/engagements", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

func TestInvalidTokenRejected(t *testing.T) {
	h := setupHarness(t)
	h.Token = "wrong-token"
	resp, _ := h.do(t, "GET", "/v1/engagements", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

func TestCreateEngagement(t *testing.T) {
	h := setupHarness(t)
	resp, body := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status: got %d, want 201; body=%s", resp.StatusCode, body)
	}
	var eng EngagementResponse
	_ = json.Unmarshal(body, &eng)
	if eng.ID != h.EngagementID {
		t.Errorf("ID: got %s, want %s", eng.ID, h.EngagementID)
	}
	if eng.State != "draft" {
		t.Errorf("State: got %s, want draft", eng.State)
	}
}

func TestCreateEngagement_DuplicateRejected(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	resp, _ := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("expected 409 on duplicate, got %d", resp.StatusCode)
	}
}

func TestCreateEngagement_BadSignatureRejected(t *testing.T) {
	h := setupHarness(t)
	// Tamper with the policy
	tampered := strings.Replace(h.PolicyContent, "198.51.100.0/24", "198.52.0.0/24", 1)
	resp, body := h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: tampered,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 on bad signature, got %d body=%s", resp.StatusCode, body)
	}
	var er ErrorResponse
	_ = json.Unmarshal(body, &er)
	if er.Error != "signature_invalid" {
		t.Errorf("error code: got %q, want signature_invalid", er.Error)
	}
}

func TestListEngagements(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	resp, body := h.do(t, "GET", "/v1/engagements", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d", resp.StatusCode)
	}
	var lst EngagementListResponse
	_ = json.Unmarshal(body, &lst)
	if len(lst.Engagements) != 1 {
		t.Errorf("Engagements length: got %d, want 1", len(lst.Engagements))
	}
}

func TestGetEngagement(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	resp, body := h.do(t, "GET", "/v1/engagements/"+h.EngagementID, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d body=%s", resp.StatusCode, body)
	}
	var eng EngagementResponse
	_ = json.Unmarshal(body, &eng)
	if eng.ID != h.EngagementID {
		t.Errorf("ID mismatch")
	}
}

func TestGetEngagement_NotFound(t *testing.T) {
	h := setupHarness(t)
	resp, _ := h.do(t, "GET", "/v1/engagements/eng-nonexistent", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestTransitionEngagement(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	// draft → authorized
	resp, body := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "authorized", Actor: "user-jdoe"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d body=%s", resp.StatusCode, body)
	}
	var eng EngagementResponse
	_ = json.Unmarshal(body, &eng)
	if eng.State != "authorized" {
		t.Errorf("State: got %s, want authorized", eng.State)
	}
}

func TestTransitionEngagement_IllegalRefused(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	// draft → active is illegal (must go through authorized)
	resp, body := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "active", Actor: "user-jdoe"})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("expected 409, got %d body=%s", resp.StatusCode, body)
	}
}

func TestEvaluate_AllowInScope(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "authorized", Actor: "user-jdoe"})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "active", Actor: "user-jdoe"})

	resp, body := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/evaluate", EvaluateRequest{
		Target:          "198.51.100.42",
		Tool:            "nmap",
		Action:          "scan",
		Category:        "recon_active",
		RiskTier:        "T1",
		CallerClearance: "CUI",
		At:              time.Date(2026, 5, 22, 10, 0, 0, 0, time.FixedZone("EDT", -4*3600)),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d body=%s", resp.StatusCode, body)
	}
	var er EvaluateResponse
	_ = json.Unmarshal(body, &er)
	if er.Decision != "allow" {
		t.Errorf("decision: got %s, want allow; result=%+v", er.Decision, er)
	}
}

// TestEvaluate_PersistentGateCache_RehydratesAfterRestart validates the
// v0.6 persistent gate cache. After a simulated control-plane restart
// (in-memory gate cache cleared), a subsequent /evaluate call must
// succeed -- the gate is rebuilt lazily from the engagement record's
// persisted PolicyContent. v0.5.x required operators to re-POST the
// policy after restart; v0.6 closes that.
func TestEvaluate_PersistentGateCache_RehydratesAfterRestart(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "authorized", Actor: "user-jdoe"})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "active", Actor: "user-jdoe"})

	// Simulate control-plane restart: drop the in-memory gate cache.
	// Real restart would also drop the *Server itself, but the engagement
	// store is on-disk so a fresh server pointing at the same store would
	// behave identically. The cache-clear is the load-bearing assertion.
	h.Server.clearGateCache()

	// First /evaluate after "restart" must work via store rehydrate.
	resp, body := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/evaluate", EvaluateRequest{
		Target:          "198.51.100.42",
		Tool:            "nmap",
		Action:          "scan",
		Category:        "recon_active",
		RiskTier:        "T1",
		CallerClearance: "CUI",
		At:              time.Date(2026, 5, 22, 10, 0, 0, 0, time.FixedZone("EDT", -4*3600)),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after cache clear (store rehydrate); got %d body=%s",
			resp.StatusCode, body)
	}
	var er EvaluateResponse
	_ = json.Unmarshal(body, &er)
	if er.Decision != "allow" {
		t.Errorf("post-rehydrate decision = %s, want allow; result=%+v", er.Decision, er)
	}

	// The rehydrated gate should now be back in the cache (subsequent
	// /evaluate calls go through the fast path, not the store).
	h.Server.gateMu.RLock()
	_, cached := h.Server.gates[h.EngagementID]
	h.Server.gateMu.RUnlock()
	if !cached {
		t.Error("expected gate to be cached after successful rehydrate")
	}
}

// TestLookupGate_NoPolicyContent_ReturnsErrGateNotLoaded covers the
// back-compat path: an engagement row written before the persistent
// cache lifecycle (PolicyContent == "") must surface ErrGateNotLoaded
// when the in-memory cache is empty, NOT a confused gate-load failure.
func TestLookupGate_NoPolicyContent_ReturnsErrGateNotLoaded(t *testing.T) {
	h := setupHarness(t)
	// Insert an engagement directly (bypass /v1/engagements which would
	// populate PolicyContent) to simulate a row from before the v0.6
	// migration.
	eng := engagement.Engagement{
		ID:              "eng-legacy-no-policy-content",
		State:           engagement.StateActive,
		PolicyHash:      "sha256:legacy",
		PolicySignature: "ed25519:legacy",
		PolicySignedBy:  "user-legacy",
		PolicyVersion:   1,
		// PolicyContent deliberately empty
	}
	if err := h.Server.store.Create(context.Background(), eng); err != nil {
		t.Fatalf("seed legacy engagement: %v", err)
	}

	_, err := h.Server.lookupGate(context.Background(), eng.ID)
	if err == nil {
		t.Fatal("expected ErrGateNotLoaded for legacy engagement, got nil")
	}
	// Errors.Is goes through wrapping; either bare equality or unwrap match.
	if err != ErrGateNotLoaded {
		t.Errorf("expected ErrGateNotLoaded, got %v", err)
	}
}

// TestDetailedHealth_PublicOperatorView confirms the /v1/health
// endpoint surfaces engagement counts + gate-cache occupancy + wrapper
// names without requiring auth (external prometheus / kubelet probes
// scrape this; auth lives at the ingress in production).
func TestDetailedHealth_PublicOperatorView(t *testing.T) {
	h := setupHarness(t)
	// Seed two engagements (one draft + one active) so by_state counts
	// have something to show.
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "authorized", Actor: "user-jdoe"})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "active", Actor: "user-jdoe"})

	savedToken := h.Token
	h.Token = "" // /v1/health is public by design
	resp, body := h.do(t, "GET", "/v1/health", nil)
	h.Token = savedToken

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d body=%s", resp.StatusCode, body)
	}
	var dh DetailedHealthResponse
	if err := json.Unmarshal(body, &dh); err != nil {
		t.Fatalf("parse health: %v body=%s", err, body)
	}
	if dh.Status != "ok" {
		t.Errorf("Status = %q, want ok", dh.Status)
	}
	if dh.Engagements.Total != 1 {
		t.Errorf("Engagements.Total = %d, want 1", dh.Engagements.Total)
	}
	if dh.Engagements.ByState["active"] != 1 {
		t.Errorf("ByState[active] = %d, want 1; full map=%v",
			dh.Engagements.ByState["active"], dh.Engagements.ByState)
	}
	if !dh.Gates.PersistentEnabled {
		t.Error("Gates.PersistentEnabled should be true when store is wired")
	}
	if dh.Gates.Cached < 1 {
		t.Errorf("Gates.Cached = %d, want >=1 (engagement create pre-caches)", dh.Gates.Cached)
	}
	if dh.Wrappers.Count < 1 {
		t.Errorf("Wrappers.Count = %d, want >=1 (synthetic recon wrapper registered)", dh.Wrappers.Count)
	}
	// Caldera + AGT not wired into Server -- expect nil.
	if dh.Adapters.Caldera != nil {
		t.Errorf("Adapters.Caldera should be nil when not configured, got %+v", dh.Adapters.Caldera)
	}
	if dh.Adapters.AGT != nil {
		t.Errorf("Adapters.AGT should be nil when not configured, got %+v", dh.Adapters.AGT)
	}
	// Uptime is a non-empty duration string (e.g. "3s").
	if dh.Uptime == "" {
		t.Error("Uptime should be populated")
	}
}

func TestEvaluate_RefuseOOS(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "authorized", Actor: "user-jdoe"})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "active", Actor: "user-jdoe"})

	resp, body := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/evaluate", EvaluateRequest{
		Target:          "10.10.0.42",
		Action:          "scan",
		Category:        "recon_active",
		RiskTier:        "T1",
		CallerClearance: "CUI",
		At:              time.Date(2026, 5, 22, 10, 0, 0, 0, time.FixedZone("EDT", -4*3600)),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d body=%s", resp.StatusCode, body)
	}
	var er EvaluateResponse
	_ = json.Unmarshal(body, &er)
	if er.Decision != "refuse" || er.Reason != "OOS_NETWORK_REFUSAL" {
		t.Errorf("expected OOS refuse, got %+v", er)
	}
}

func TestEvaluate_NotActiveRefused(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	// Evaluate without activating
	resp, _ := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/evaluate", EvaluateRequest{
		Target: "198.51.100.42",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("expected 409 on inactive engagement, got %d", resp.StatusCode)
	}
}

func TestEvaluate_WithCommitment(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "authorized", Actor: "user-jdoe"})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "active", Actor: "user-jdoe"})

	// Build a T4 request that would escalate
	target := "https://app.acme.example/api/v2"

	// Issue a commitment receipt for it (signed by the approver, not the operator!)
	// SignedAt must align with the evaluate's synthetic time, otherwise the
	// receipt appears expired in the synthetic timeline.
	syntheticNow := time.Date(2026, 5, 22, 9, 30, 0, 0, time.FixedZone("EDT", -4*3600))
	receipt, err := commitment.Issue(commitment.IssueOptions{
		Request: commitment.RequestSummary{
			EngagementID: h.EngagementID,
			Tool:         "burp",
			Target:       target,
			Action:       "scan",
			Category:     "exploitation",
			RiskTier:     "T4",
		},
		SignedBy:  "user-jdoe",
		Reason:    "approved per OOB",
		SignedAt:  syntheticNow,
		ExpiresIn: 60 * time.Minute,
	}, h.ApproverPriv)
	if err != nil {
		t.Fatal(err)
	}
	receiptYAML, err := yaml.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}

	resp, body := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/evaluate", EvaluateRequest{
		Target:          target,
		Tool:            "burp",
		Action:          "scan",
		Category:        "exploitation",
		RiskTier:        "T4",
		CallerClearance: "CUI",
		Commitments:     []string{string(receiptYAML)},
		At:              time.Date(2026, 5, 22, 10, 0, 0, 0, time.FixedZone("EDT", -4*3600)),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d body=%s", resp.StatusCode, body)
	}
	var er EvaluateResponse
	_ = json.Unmarshal(body, &er)
	// A T4 exploitation request without commitments would escalate at
	// ToolCallInspectorCheck. With a valid commitment, the check passes,
	// and the final response comes from a later check in the pipeline
	// (currently RateLimitCheck). Test that decision is allow — the
	// structural proof that HITL was satisfied is the absence of escalation.
	if er.Decision != "allow" {
		t.Errorf("expected allow (HITL satisfied by receipt), got %+v", er)
	}
}

func TestInvoke_AllowExecutesWrapper(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "authorized", Actor: "user-jdoe"})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "active", Actor: "user-jdoe"})

	resp, body := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/invoke", InvokeRequest{
		Tool:            "synthetic_recon",
		Target:          "acme.example",
		Category:        "recon_passive",
		RiskTier:        "T0",
		CallerClearance: "CUI",
		At:              time.Date(2026, 5, 22, 10, 0, 0, 0, time.FixedZone("EDT", -4*3600)),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d body=%s", resp.StatusCode, body)
	}
	var ir InvokeResponse
	if err := json.Unmarshal(body, &ir); err != nil {
		t.Fatal(err)
	}
	if ir.Decision != "allow" {
		t.Errorf("decision: got %s, want allow; resp=%+v", ir.Decision, ir)
	}
	if ir.Execution == nil {
		t.Fatal("Execution not populated for allow decision")
	}
	if ir.Execution.FindingCount != 4 {
		t.Errorf("FindingCount: got %d, want 4", ir.Execution.FindingCount)
	}
	if ir.Execution.BundleHash == "" {
		t.Error("BundleHash not populated")
	}
}

func TestInvoke_RefuseDoesNotExecute(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "authorized", Actor: "user-jdoe"})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "active", Actor: "user-jdoe"})

	resp, body := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/invoke", InvokeRequest{
		Tool:            "synthetic_recon",
		Target:          "10.10.0.42", // OOS
		Category:        "recon_passive",
		RiskTier:        "T0",
		CallerClearance: "CUI",
		At:              time.Date(2026, 5, 22, 10, 0, 0, 0, time.FixedZone("EDT", -4*3600)),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d", resp.StatusCode)
	}
	var ir InvokeResponse
	_ = json.Unmarshal(body, &ir)
	if ir.Decision != "refuse" {
		t.Errorf("decision: got %s, want refuse", ir.Decision)
	}
	if ir.Execution != nil {
		t.Error("Execution should be nil on refuse")
	}
}

func TestInvoke_UnknownToolRefused(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "authorized", Actor: "user-jdoe"})
	h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/transition",
		TransitionRequest{To: "active", Actor: "user-jdoe"})

	resp, _ := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/invoke", InvokeRequest{
		Tool:   "nonexistent_tool",
		Target: "acme.example",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 on unknown tool, got %d", resp.StatusCode)
	}
}

func TestInvoke_NonActiveEngagementRefused(t *testing.T) {
	h := setupHarness(t)
	h.do(t, "POST", "/v1/engagements", CreateEngagementRequest{
		PolicyContent: h.PolicyContent,
	})
	// Skip activate
	resp, _ := h.do(t, "POST", "/v1/engagements/"+h.EngagementID+"/invoke", InvokeRequest{
		Tool:   "synthetic_recon",
		Target: "acme.example",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("expected 409 on non-active, got %d", resp.StatusCode)
	}
}

func TestRecoveryMiddleware(t *testing.T) {
	// Construct a server with a panicking handler to confirm recovery returns 500.
	dir := t.TempDir()
	auditKey := make([]byte, 32)
	auditWriter, _ := audit.NewWriter(filepath.Join(dir, "chain.jsonl"), auditKey)
	defer auditWriter.Close()
	auditReg := audit.NewSharedRegistry(auditWriter)
	store, _ := engagement.OpenSQLite(filepath.Join(dir, "store.db"), auditReg)
	defer store.Close() //nolint:errcheck
	pub, _ := fixedKeypair(99)
	srv, _ := New(ServerConfig{
		EngagementStore: store,
		AuditRegistry:   auditReg,
		OperatorPub:     pub,
		AuthTokens:      map[string]string{"t": "u"},
		Logger:          log.New(io.Discard, "", 0),
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/panic", func(_ http.ResponseWriter, _ *http.Request) {
		panic("synthetic")
	})
	wrapped := srv.recoveryMiddleware(mux)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/panic", nil)
	wrapped.ServeHTTP(w, r)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 on panic, got %d", w.Code)
	}
}

// Reserved imports (avoid unused warnings if a test gets removed)
var _ = hex.EncodeToString
var _ = os.Stat
