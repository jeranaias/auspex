package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/engagement"
)

// fixture spins up a temp engagement + audit chain + key on disk so we
// can run the bundle pipeline end-to-end in a single test. Keeping all
// the substrate plumbing inside fixture lets test bodies stay focused
// on bundle-output assertions.
type bundleFixture struct {
	t            *testing.T
	dir          string
	storePath    string
	auditRoot    string
	auditKeyDir  string
	policyPath   string
	engagementID string
	keyBytes     []byte
}

func newBundleFixture(t *testing.T) *bundleFixture {
	t.Helper()
	dir := t.TempDir()
	f := &bundleFixture{
		t:            t,
		dir:          dir,
		storePath:    filepath.Join(dir, "engagements.db"),
		auditRoot:    filepath.Join(dir, "audit"),
		auditKeyDir:  filepath.Join(dir, "audit-keys"),
		policyPath:   filepath.Join(dir, "policy.signed.yaml"),
		engagementID: "eng-2026-05-bundle-test",
	}
	if err := os.MkdirAll(f.auditRoot, 0o700); err != nil {
		t.Fatalf("mkdir audit root: %v", err)
	}
	if err := os.MkdirAll(f.auditKeyDir, 0o700); err != nil {
		t.Fatalf("mkdir audit key dir: %v", err)
	}

	// Per-engagement HMAC key + registry.
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	f.keyBytes = keyBytes
	keyHex := hex.EncodeToString(keyBytes)
	if err := os.WriteFile(filepath.Join(f.auditKeyDir, f.engagementID+".hex"),
		[]byte(keyHex+"\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	reg, err := audit.NewDiskRegistry(f.auditRoot, f.auditKeyDir)
	if err != nil {
		t.Fatalf("audit registry: %v", err)
	}

	// Build a 3-entry chain on the per-engagement registry. The shape
	// matches anything you'd see in a real engagement: append a couple
	// state_transition + check_result entries so verify has something
	// substantive to walk.
	chain, err := reg.For(f.engagementID)
	if err != nil {
		t.Fatalf("open chain: %v", err)
	}
	mustAppend := func(kind audit.Kind, detail map[string]any) {
		t.Helper()
		entry := audit.Entry{
			SchemaVersion: audit.SchemaVersion,
			Timestamp:     time.Now().UTC(),
			EngagementID:  f.engagementID,
			Kind:          kind,
			Detail:        detail,
		}
		if _, err := chain.Append(entry); err != nil {
			t.Fatalf("append %s: %v", kind, err)
		}
	}
	mustAppend(audit.KindStateTransition, map[string]any{"from": "draft", "to": "authorized"})
	mustAppend(audit.KindCheckResult, map[string]any{"check": "AmendmentInFlightCheck", "outcome": "allow"})
	mustAppend(audit.KindStateTransition, map[string]any{"from": "authorized", "to": "active"})

	// Engagement store record.
	store, err := engagement.OpenSQLite(f.storePath, reg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	eng := engagement.Engagement{
		ID:             f.engagementID,
		State:          engagement.StateActive,
		PolicyHash:     "sha256:dummy",
		PolicySignedBy: "ed25519:test-operator",
		PolicyVersion:  1,
		CreatedAt:      time.Now().UTC(),
		StateChangedAt: time.Now().UTC(),
	}
	if err := store.Create(context.Background(), eng); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	_ = store.Close()

	// Fake policy file for --include-policy.
	if err := os.WriteFile(f.policyPath, []byte("policy_version: 1\nname: bundle-test\n"), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return f
}

func TestBundleCreate_HappyPath(t *testing.T) {
	f := newBundleFixture(t)
	out := filepath.Join(f.dir, "bundle-out")
	opts := bundleOpts{
		engagementID:  f.engagementID,
		storePath:     f.storePath,
		auditRoot:     f.auditRoot,
		auditKeyDir:   f.auditKeyDir,
		policyPath:    f.policyPath,
		outDir:        out,
		includePolicy: true,
	}
	if err := resolveChainPaths(&opts); err != nil {
		t.Fatalf("resolveChainPaths: %v", err)
	}
	if err := runCreate(context.Background(), &opts, os.Stdout); err != nil {
		t.Fatalf("runCreate: %v", err)
	}

	// Every expected on-disk artifact present?
	onDisk := []string{
		"README.md", "MANIFEST.json", "chain.jsonl", "audit-verify.txt",
		"engagement.json", "policy.signed.yaml", "report.md", "report.html",
		"verify.sh",
	}
	for _, n := range onDisk {
		path := filepath.Join(out, n)
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("missing artifact %s: %v", n, err)
			continue
		}
		if info.Size() == 0 {
			t.Errorf("artifact %s is empty", n)
		}
	}
	// MANIFEST.json deliberately omits itself from its own SHA-256 map
	// (chicken-and-egg). The recipient verifies it separately via signature
	// or sidecar checksum.
	manifestCovered := []string{
		"README.md", "chain.jsonl", "audit-verify.txt",
		"engagement.json", "policy.signed.yaml", "report.md", "report.html",
		"verify.sh",
	}

	// audit-verify.txt asserts chain validity.
	verifyTxt, err := os.ReadFile(filepath.Join(out, "audit-verify.txt"))
	if err != nil {
		t.Fatalf("read audit-verify.txt: %v", err)
	}
	if !strings.Contains(string(verifyTxt), "valid:           true") {
		t.Errorf("audit-verify.txt missing 'valid: true':\n%s", verifyTxt)
	}
	if !strings.Contains(string(verifyTxt), "CHAIN VERIFIED") {
		t.Errorf("audit-verify.txt missing 'CHAIN VERIFIED' banner")
	}

	// MANIFEST.json covers every artifact + has chain_final_hmac.
	manBytes, err := os.ReadFile(filepath.Join(out, "MANIFEST.json"))
	if err != nil {
		t.Fatalf("read MANIFEST.json: %v", err)
	}
	var man BundleManifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if !man.ChainValid {
		t.Errorf("manifest.chain_valid = false")
	}
	if man.ChainEntries != 3 {
		t.Errorf("manifest.chain_entries = %d, want 3", man.ChainEntries)
	}
	if man.ChainFinalHMAC == "" {
		t.Errorf("manifest.chain_final_hmac is empty")
	}
	if man.EngagementID != f.engagementID {
		t.Errorf("manifest.engagement_id = %q, want %q", man.EngagementID, f.engagementID)
	}
	for _, n := range manifestCovered {
		if _, ok := man.Artifacts[n]; !ok {
			t.Errorf("manifest missing artifact %s", n)
		}
	}
	if _, ok := man.Artifacts["MANIFEST.json"]; ok {
		t.Error("manifest should not include itself in its own artifact map")
	}

	// key.hex must NOT be present (we did not pass --include-key).
	if _, err := os.Stat(filepath.Join(out, "key.hex")); err == nil {
		t.Error("key.hex unexpectedly bundled without --include-key")
	}
}

func TestBundleCreate_IncludeKey(t *testing.T) {
	f := newBundleFixture(t)
	out := filepath.Join(f.dir, "bundle-out")
	opts := bundleOpts{
		engagementID:  f.engagementID,
		storePath:     f.storePath,
		auditRoot:     f.auditRoot,
		auditKeyDir:   f.auditKeyDir,
		policyPath:    f.policyPath,
		outDir:        out,
		includeKey:    true,
		includePolicy: true,
	}
	if err := resolveChainPaths(&opts); err != nil {
		t.Fatalf("resolveChainPaths: %v", err)
	}
	if err := runCreate(context.Background(), &opts, os.Stdout); err != nil {
		t.Fatalf("runCreate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "key.hex")); err != nil {
		t.Errorf("--include-key passed but key.hex missing: %v", err)
	}
	// verify.sh should now reference key.hex, not the not-bundled stub.
	sh, _ := os.ReadFile(filepath.Join(out, "verify.sh"))
	if !strings.Contains(string(sh), "--key key.hex") {
		t.Errorf("verify.sh missing --key key.hex line:\n%s", sh)
	}
}

func TestBundleCreate_MissingEngagement(t *testing.T) {
	f := newBundleFixture(t)
	opts := bundleOpts{
		engagementID: "no-such-engagement",
		storePath:    f.storePath,
		auditRoot:    f.auditRoot,
		auditKeyDir:  f.auditKeyDir,
		outDir:       filepath.Join(f.dir, "no-bundle"),
	}
	_ = resolveChainPaths(&opts)
	err := runCreate(context.Background(), &opts, os.Stdout)
	if err == nil {
		t.Fatal("expected error on missing engagement")
	}
	// The chain path lookup fires first when the engagement-id is wrong --
	// either flavor of failure is acceptable here, but we MUST fail.
}

func TestResolveChainPaths_RequiresOneSource(t *testing.T) {
	opts := bundleOpts{engagementID: "eng-x"}
	if err := resolveChainPaths(&opts); err == nil {
		t.Error("expected error when neither --chain nor --audit-root provided")
	}
}

func TestReadFinalHMAC_ReturnsLastEntry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "chain.jsonl")
	lines := []string{
		`{"sequence":1,"this_hmac":"aaaa"}`,
		`{"sequence":2,"this_hmac":"bbbb"}`,
		`{"sequence":3,"this_hmac":"cccc"}`,
		``, // trailing blank line should be ignored
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := readFinalHMAC(path)
	if err != nil {
		t.Fatalf("readFinalHMAC: %v", err)
	}
	if got != "cccc" {
		t.Errorf("got %q, want cccc", got)
	}
}
