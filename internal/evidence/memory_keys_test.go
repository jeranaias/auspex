package evidence

import (
	"bytes"
	"errors"
	"testing"
)

func TestMemoryKeyRegistry_GenerateAndResolve(t *testing.T) {
	r := NewMemoryKeyRegistry()
	ref, err := r.Generate("ENG-mem")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if ref != "ENG-mem.hex" {
		t.Errorf("ref = %q", ref)
	}
	key, err := r.Resolve(ref)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(key) != keyBytes {
		t.Errorf("key length = %d", len(key))
	}
}

func TestMemoryKeyRegistry_GenerateIdempotent(t *testing.T) {
	r := NewMemoryKeyRegistry()
	ref1, _ := r.Generate("ENG-idem")
	bytes1, _ := r.Resolve(ref1)
	ref2, _ := r.Generate("ENG-idem")
	bytes2, _ := r.Resolve(ref2)
	if ref1 != ref2 {
		t.Errorf("Generate produced different refs: %q vs %q", ref1, ref2)
	}
	if !bytes.Equal(bytes1, bytes2) {
		t.Error("Generate rotated the key on repeat call")
	}
}

func TestMemoryKeyRegistry_DistinctEngagementsGetDistinctKeys(t *testing.T) {
	r := NewMemoryKeyRegistry()
	refA, _ := r.Generate("ENG-A")
	refB, _ := r.Generate("ENG-B")
	keyA, _ := r.Resolve(refA)
	keyB, _ := r.Resolve(refB)
	if bytes.Equal(keyA, keyB) {
		t.Fatal("two engagements got the same key")
	}
}

func TestMemoryKeyRegistry_ResolveRejectsUnknownReference(t *testing.T) {
	r := NewMemoryKeyRegistry()
	_, _ = r.Generate("ENG-x")
	for _, ref := range []string{
		"",
		"not-a-key",
		"../escape.hex",
		`escape\path.hex`,
		"missing.hex",
	} {
		if _, err := r.Resolve(ref); !errors.Is(err, ErrUnknownReference) {
			t.Errorf("Resolve(%q): expected ErrUnknownReference, got %v", ref, err)
		}
	}
}

func TestMemoryKeyRegistry_RejectsUnsafeID(t *testing.T) {
	r := NewMemoryKeyRegistry()
	for _, id := range []string{"", "..", "with/slash", `with\back`, "with space"} {
		if _, err := r.Generate(id); !errors.Is(err, ErrInvalidEngagementID) {
			t.Errorf("Generate(%q): expected ErrInvalidEngagementID, got %v", id, err)
		}
	}
}

func TestMemoryKeyRegistry_CloseZeroesAndForgets(t *testing.T) {
	r := NewMemoryKeyRegistry()
	ref, _ := r.Generate("ENG-z")
	if _, err := r.Resolve(ref); err != nil {
		t.Fatal(err)
	}
	r.Close()
	if _, err := r.Resolve(ref); !errors.Is(err, ErrUnknownReference) {
		t.Errorf("expected ErrUnknownReference after Close, got %v", err)
	}
}
