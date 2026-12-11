package evidence

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDiskKeyRegistry_GenerateCreatesKey(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskKeyRegistry(dir)
	if err != nil {
		t.Fatalf("NewDiskKeyRegistry: %v", err)
	}

	ref, err := reg.Generate("ENG-001")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if ref != "ENG-001.hex" {
		t.Fatalf("ref = %q, want %q", ref, "ENG-001.hex")
	}
	if _, err := os.Stat(filepath.Join(dir, ref)); err != nil {
		t.Fatalf("key file missing: %v", err)
	}

	key, err := reg.Resolve(ref)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(key) != keyBytes {
		t.Fatalf("key length = %d, want %d", len(key), keyBytes)
	}
}

func TestDiskKeyRegistry_GenerateIdempotent(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskKeyRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	ref1, err := reg.Generate("ENG-IDEM")
	if err != nil {
		t.Fatal(err)
	}
	bytes1, err := reg.Resolve(ref1)
	if err != nil {
		t.Fatal(err)
	}

	ref2, err := reg.Generate("ENG-IDEM")
	if err != nil {
		t.Fatal(err)
	}
	if ref1 != ref2 {
		t.Fatalf("Generate produced different references: %q then %q", ref1, ref2)
	}
	bytes2, err := reg.Resolve(ref2)
	if err != nil {
		t.Fatal(err)
	}
	if string(bytes1) != string(bytes2) {
		t.Fatal("Generate should not rotate the key on repeat call")
	}
}

func TestDiskKeyRegistry_DistinctEngagementsGetDistinctKeys(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskKeyRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	refA, _ := reg.Generate("ENG-A")
	refB, _ := reg.Generate("ENG-B")
	keyA, _ := reg.Resolve(refA)
	keyB, _ := reg.Resolve(refB)
	if string(keyA) == string(keyB) {
		t.Fatal("two engagements got the same key — RNG broken or layout broken")
	}
}

func TestDiskKeyRegistry_RejectsUnsafeID(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskKeyRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "..", "with/slash", "with\\back", "with space"} {
		if _, err := reg.Generate(id); !errors.Is(err, ErrInvalidEngagementID) {
			t.Errorf("Generate(%q): expected ErrInvalidEngagementID, got %v", id, err)
		}
	}
}

func TestDiskKeyRegistry_ResolveRejectsUnknownReference(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskKeyRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}

	cases := []string{
		"",
		"not-a-key",       // no .hex suffix
		"../escape.hex",   // path separator
		`escape\path.hex`, // backslash separator
	}
	for _, ref := range cases {
		if _, err := reg.Resolve(ref); !errors.Is(err, ErrUnknownReference) && err == nil {
			t.Errorf("Resolve(%q): expected ErrUnknownReference, got nil", ref)
		}
	}
}
