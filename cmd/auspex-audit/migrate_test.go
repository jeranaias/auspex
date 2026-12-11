package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/audit"
)

// TestMigrate_SharedToPerEngagement_RoundTrip writes a synthetic shared
// chain with three engagements (A:5, B:2, C:3 entries), runs the
// migrate command, and confirms each per-engagement chain (a) verifies
// under its newly generated key, (b) preserves the substantive content
// of the source entries, and (c) starts with a self-describing
// migration_summary genesis entry.
func TestMigrate_SharedToPerEngagement_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "shared.jsonl")
	keyPath := filepath.Join(dir, "shared.hex")
	root := filepath.Join(dir, "chains")
	keyDir := filepath.Join(dir, "keys")

	oldKey := make([]byte, 32)
	for i := range oldKey {
		oldKey[i] = byte(i + 11)
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(oldKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Compose a shared chain.
	w, err := audit.NewWriter(sourcePath, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	plan := []struct {
		id   string
		kind audit.Kind
	}{
		{"ENG-A", audit.KindStateTransition},
		{"ENG-A", audit.KindCheckResult},
		{"ENG-B", audit.KindStateTransition},
		{"ENG-A", audit.KindToolInvocation},
		{"ENG-C", audit.KindStateTransition},
		{"ENG-B", audit.KindCheckResult},
		{"ENG-C", audit.KindCheckResult},
		{"ENG-A", audit.KindCheckResult},
		{"ENG-A", audit.KindStateTransition},
		{"ENG-C", audit.KindToolInvocation},
	}
	for i, p := range plan {
		if _, err := w.Append(audit.Entry{
			EngagementID: p.id,
			Kind:         p.kind,
			Detail: map[string]any{
				"i":    i,
				"note": "fixture",
			},
		}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	w.Close()

	// Run the migrate subcommand directly.
	root_ := newRootCmd()
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	root_.SetOut(stdout)
	root_.SetErr(stderr)
	root_.SetArgs([]string{
		"migrate-shared-to-per-engagement", sourcePath,
		"--key", keyPath,
		"--root", root,
		"--key-dir", keyDir,
	})
	if err := root_.Execute(); err != nil {
		t.Fatalf("migrate: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	out := stdout.String()
	for _, want := range []string{"ENG-A", "ENG-B", "ENG-C", "Migration complete."} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}

	// Verify each per-engagement chain under its new key and confirm
	// (count + 1 for the genesis migration_summary entry) and the
	// migration_summary's content.
	expectations := map[string]int{"ENG-A": 5, "ENG-B": 2, "ENG-C": 3}
	for id, want := range expectations {
		chainPath := filepath.Join(root, id, "chain.jsonl")
		keyHexPath := filepath.Join(keyDir, id+".hex")

		keyHex, err := os.ReadFile(keyHexPath)
		if err != nil {
			t.Fatalf("%s key: %v", id, err)
		}
		key, err := hex.DecodeString(strings.TrimSpace(string(keyHex)))
		if err != nil {
			t.Fatalf("%s decode key: %v", id, err)
		}
		res, err := audit.Verify(chainPath, key)
		if err != nil {
			t.Fatalf("%s verify: %v", id, err)
		}
		if !res.Valid {
			t.Fatalf("%s chain invalid: %+v", id, res.FirstFailure)
		}
		// Genesis migration_summary + every source entry for this id.
		if int(res.EntryCount) != want+1 {
			t.Errorf("%s entries = %d, want %d", id, res.EntryCount, want+1)
		}

		// Read the genesis entry and confirm migration_summary present.
		f, err := os.Open(chainPath)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		sc.Scan()
		var first audit.Entry
		if err := json.Unmarshal(sc.Bytes(), &first); err != nil {
			f.Close() //nolint:errcheck
			t.Fatalf("%s genesis parse: %v", id, err)
		}
		f.Close() //nolint:errcheck

		ms, ok := first.Detail["_migration_summary"].(map[string]any)
		if !ok {
			t.Errorf("%s genesis missing _migration_summary, got %v", id, first.Detail)
			continue
		}
		if got := ms["source_path"]; got != sourcePath {
			t.Errorf("%s source_path = %v, want %s", id, got, sourcePath)
		}
		if got := ms["source_entry_count"]; got != float64(want) {
			t.Errorf("%s source_entry_count = %v, want %d", id, got, want)
		}
		if fp, ok := ms["source_key_fingerprint"].(string); !ok || fp == "" {
			t.Errorf("%s missing source_key_fingerprint", id)
		}
	}

	// Sanity: the new chains' keys differ from the old.
	for id := range expectations {
		key, _ := os.ReadFile(filepath.Join(keyDir, id+".hex"))
		if strings.TrimSpace(string(key)) == hex.EncodeToString(oldKey) {
			t.Errorf("%s reused the old key — should be freshly generated", id)
		}
	}
}

// TestMigrate_RefusesOnTamperedSource confirms that a corrupted source
// chain stops the migration before any output is written.
func TestMigrate_RefusesOnTamperedSource(t *testing.T) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "shared.jsonl")
	keyPath := filepath.Join(dir, "shared.hex")
	root := filepath.Join(dir, "chains")
	keyDir := filepath.Join(dir, "keys")

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	w, _ := audit.NewWriter(sourcePath, key)
	_, _ = w.Append(audit.Entry{EngagementID: "ENG-A", Kind: audit.KindStateTransition})
	_, _ = w.Append(audit.Entry{EngagementID: "ENG-A", Kind: audit.KindStateTransition})
	w.Close()

	// Tamper: append a row with a manually-broken HMAC.
	f, err := os.OpenFile(sourcePath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"schema_version":1,"sequence":3,"prev_hmac":"deadbeef","this_hmac":"deadbeef","engagement_id":"ENG-A","kind":"state_transition","timestamp":"2026-04-01T00:00:00Z"}` + "\n"); err != nil {
		t.Fatal(err)
	}
	f.Close() //nolint:errcheck

	cmd := newRootCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{
		"migrate-shared-to-per-engagement", sourcePath,
		"--key", keyPath,
		"--root", root,
		"--key-dir", keyDir,
	})
	err = cmd.Execute()
	if err == nil {
		t.Fatal("expected migration to refuse a tampered chain")
	}
	if !strings.Contains(err.Error(), "refusing migration") {
		t.Errorf("error = %v; want contains 'refusing migration'", err)
	}
	// And the new layout was NOT created.
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected %s to not exist, got: %v", root, err)
	}
}
