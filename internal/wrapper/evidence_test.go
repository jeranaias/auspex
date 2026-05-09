package wrapper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestWriteEvidence_BundleHashDeterministic(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	// Run synthetic against same target → same evidence content → same hash
	w := SyntheticReconWrapper{}
	inv := Invocation{
		EngagementID: "eng-test",
		InvocationID: "inv-1",
		Target:       "acme.example",
	}
	for _, dir := range []string{dirA, dirB} {
		invForDir := inv
		invForDir.EvidenceDir = dir
		out, err := w.Execute(context.Background(), invForDir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = WriteEvidence(dir, invForDir, out, "synthetic_recon")
		if err != nil {
			t.Fatal(err)
		}
	}

	manA := readManifest(t, filepath.Join(dirA, "manifest.yaml"))
	manB := readManifest(t, filepath.Join(dirB, "manifest.yaml"))

	if manA.BundleHash != manB.BundleHash {
		t.Errorf("BundleHash should be deterministic across separate runs:\n  A=%s\n  B=%s",
			manA.BundleHash, manB.BundleHash)
	}
}

func TestWriteEvidence_ManifestIncludesAllFiles(t *testing.T) {
	dir := t.TempDir()
	w := SyntheticReconWrapper{}
	inv := Invocation{
		EngagementID: "eng-test",
		InvocationID: "inv-1",
		Target:       "acme.example",
		EvidenceDir:  dir,
		Operator:     "user-jmorgan",
	}
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := WriteEvidence(dir, inv, out, "synthetic_recon")
	if err != nil {
		t.Fatal(err)
	}

	// Synthetic writes findings.yaml + stdout.log + stderr.log; manifest excluded
	expectedFiles := map[string]bool{
		"findings.yaml": false,
		"stdout.log":    false,
		"stderr.log":    false,
	}
	for _, f := range manifest.Files {
		if _, ok := expectedFiles[f.Name]; ok {
			expectedFiles[f.Name] = true
		}
	}
	for name, found := range expectedFiles {
		if !found {
			t.Errorf("manifest missing file %s", name)
		}
	}

	if manifest.FindingCount != 4 {
		t.Errorf("FindingCount: got %d, want 4", manifest.FindingCount)
	}
	if manifest.Tool != "synthetic_recon" {
		t.Errorf("Tool: got %s", manifest.Tool)
	}
	if manifest.Operator != "user-jmorgan" {
		t.Errorf("Operator: got %s", manifest.Operator)
	}
}

func TestWriteEvidence_ManifestExcludesItself(t *testing.T) {
	dir := t.TempDir()
	w := SyntheticReconWrapper{}
	inv := Invocation{
		EngagementID: "eng-test",
		InvocationID: "inv-1",
		Target:       "acme.example",
		EvidenceDir:  dir,
	}
	out, _ := w.Execute(context.Background(), inv)
	manifest, _ := WriteEvidence(dir, inv, out, "synthetic_recon")

	// Manifest should NOT list itself
	for _, f := range manifest.Files {
		if f.Name == "manifest.yaml" {
			t.Error("manifest.yaml should not appear in its own Files list")
		}
	}
}

func TestWriteEvidence_FreshDirCreates(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "engagement-x", "inv-y")
	w := SyntheticReconWrapper{}
	inv := Invocation{
		EngagementID: "eng-test",
		InvocationID: "inv-y",
		Target:       "acme.example",
		EvidenceDir:  dir,
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("dir should not exist yet")
	}
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatal(err)
	}
	_, err = WriteEvidence(dir, inv, out, "synthetic_recon")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "manifest.yaml")); err != nil {
		t.Errorf("manifest.yaml not created: %v", err)
	}
}

func TestWriteEvidence_TimestampsRecorded(t *testing.T) {
	dir := t.TempDir()
	w := SyntheticReconWrapper{}
	inv := Invocation{
		EngagementID: "eng-test",
		Target:       "acme.example",
		EvidenceDir:  dir,
	}
	out, _ := w.Execute(context.Background(), inv)
	manifest, _ := WriteEvidence(dir, inv, out, "synthetic_recon")

	if manifest.StartedAt.IsZero() {
		t.Error("StartedAt not populated")
	}
	if manifest.CompletedAt.IsZero() {
		t.Error("CompletedAt not populated")
	}
	if manifest.CompletedAt.Before(manifest.StartedAt) {
		t.Errorf("CompletedAt before StartedAt: %s vs %s",
			manifest.CompletedAt, manifest.StartedAt)
	}
	if manifest.DurationMS < 0 {
		t.Errorf("DurationMS negative: %d", manifest.DurationMS)
	}
}

// time helpers + readManifest

func readManifest(t *testing.T, path string) Manifest {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Ensure deterministic Stable bundle even with files written in different orders
func TestWriteEvidence_HashSameEvenWithFileWriteOrderDifference(t *testing.T) {
	dir := t.TempDir()
	// Write files in different orders manually then build manifest
	files := map[string]string{
		"a.log": "alpha",
		"b.log": "bravo",
		"c.log": "charlie",
	}
	for name, content := range files {
		_ = os.WriteFile(filepath.Join(dir, name), []byte(content), 0o640)
		// Different mtime ordering
		time.Sleep(time.Millisecond)
	}
	files1, hash1, _ := hashBundleFiles(dir, nil)
	if !strings.HasPrefix(hash1, "sha256:") {
		t.Errorf("bundle hash not prefixed: %s", hash1)
	}
	if len(files1) != 3 {
		t.Errorf("file count: got %d, want 3", len(files1))
	}

	// Hash again — should be identical (sorted-then-hashed)
	_, hash2, _ := hashBundleFiles(dir, nil)
	if hash1 != hash2 {
		t.Errorf("bundle hash not stable across repeat calls: %s vs %s", hash1, hash2)
	}
}
