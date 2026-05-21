package wrapper

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/evidence"
)

// TestWriteEvidence_EncryptedBundleRoundTrip runs the synthetic recon
// wrapper, encrypts the bundle under a fixed key, then decrypts the
// findings file using the manifest-recorded plain hash + nonce and
// confirms the cleartext matches what the wrapper produced.
//
// This is the "PR 2.1 happy path" — encrypted at rest, integrity-
// preserving, plain-hash recorded in manifest, ciphertext on disk.
func TestWriteEvidence_EncryptedBundleRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 0xCC)
	}

	w := SyntheticReconWrapper{}
	inv := Invocation{
		EngagementID:  "ENG-ENC",
		InvocationID:  "inv-test-001",
		Target:        "acme.example",
		Operator:      "user-jmorgan",
		EvidenceDir:   dir,
		EncryptionKey: key,
	}
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	manifest, err := WriteEvidence(dir, inv, out, "synthetic_recon")
	if err != nil {
		t.Fatalf("WriteEvidence: %v", err)
	}
	if manifest.EncAlgo != evidence.AlgoAESGCM {
		t.Fatalf("EncAlgo = %q, want %q", manifest.EncAlgo, evidence.AlgoAESGCM)
	}

	// Walk manifest entries; every non-manifest file must have a
	// plain_hash + nonce, and the on-disk content must NOT contain the
	// plaintext findings (a smoke test that encryption actually ran).
	var foundFindings bool
	for _, mf := range manifest.Files {
		if mf.PlainHash == "" || mf.Nonce == "" {
			t.Errorf("file %s missing plain_hash or nonce: %+v", mf.Name, mf)
		}
		if mf.Name == "findings.yaml" {
			foundFindings = true
			data, err := os.ReadFile(filepath.Join(dir, mf.Name))
			if err != nil {
				t.Fatalf("read findings: %v", err)
			}
			// The wrapper's synthetic recon emits "open_port" findings;
			// the ciphertext must not contain that token.
			if bytes.Contains(data, []byte("open_port")) {
				t.Error("ciphertext contains plaintext findings token")
			}
			plain, err := evidence.Decrypt(data, key)
			if err != nil {
				t.Fatalf("decrypt findings: %v", err)
			}
			if !bytes.Contains(plain, []byte("open_port")) {
				t.Error("decrypted findings missing expected token")
			}
		}
	}
	if !foundFindings {
		t.Fatal("findings.yaml not present in manifest")
	}

	// Manifest itself stays unencrypted so a verifier can interpret
	// the bundle without a key.
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.yaml"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var roundTrip Manifest
	if err := yaml.Unmarshal(manifestBytes, &roundTrip); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if roundTrip.EncAlgo != evidence.AlgoAESGCM {
		t.Errorf("manifest.yaml EncAlgo round-trip = %q", roundTrip.EncAlgo)
	}
}

// TestWriteEvidence_NoKeyLeavesBundlePlain confirms the back-compat
// path: when no encryption key is provided, the manifest reports
// EncAlgo="" and files have no nonce/plain_hash recorded.
func TestWriteEvidence_NoKeyLeavesBundlePlain(t *testing.T) {
	dir := t.TempDir()
	w := SyntheticReconWrapper{}
	inv := Invocation{
		EngagementID: "ENG-PLAIN",
		InvocationID: "inv-plain-001",
		Target:       "acme.example",
		Operator:     "user-jmorgan",
		EvidenceDir:  dir,
	}
	out, _ := w.Execute(context.Background(), inv)
	manifest, err := WriteEvidence(dir, inv, out, "synthetic_recon")
	if err != nil {
		t.Fatalf("WriteEvidence: %v", err)
	}
	if manifest.EncAlgo != "" {
		t.Errorf("EncAlgo = %q, want empty (no key supplied)", manifest.EncAlgo)
	}
	for _, mf := range manifest.Files {
		if mf.PlainHash != "" || mf.Nonce != "" {
			t.Errorf("file %s should have no plain_hash/nonce when unencrypted: %+v", mf.Name, mf)
		}
	}
}
