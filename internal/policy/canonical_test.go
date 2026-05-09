package policy

import (
	"strings"
	"testing"
)

func TestCanonical_NonEmpty(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	canon, err := Canonical(doc)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	if len(canon) == 0 {
		t.Fatal("canonical output is empty")
	}
	// Sanity: contains some expected content
	if !strings.Contains(string(canon), "eng-2026-0517-acme") {
		t.Error("canonical output missing engagement id")
	}
}

func TestCanonical_RoundTripIsIdentity(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	first, err := Canonical(doc)
	if err != nil {
		t.Fatalf("first canonical: %v", err)
	}

	roundTrip, err := ParseBytes(first)
	if err != nil {
		t.Fatalf("parse first canonical: %v", err)
	}

	second, err := Canonical(roundTrip)
	if err != nil {
		t.Fatalf("second canonical: %v", err)
	}

	if string(first) != string(second) {
		t.Errorf("round-trip not identity:\n--- first ---\n%s\n--- second ---\n%s\n",
			first, second)
	}
}

func TestCanonicalHash_Deterministic(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	h1, err := CanonicalHash(doc)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	h2, err := CanonicalHash(doc)
	if err != nil {
		t.Fatalf("hash again: %v", err)
	}
	if h1 != h2 {
		t.Errorf("hash not deterministic: %s vs %s", h1, h2)
	}
	if !strings.HasPrefix(h1, "sha256:") {
		t.Errorf("hash missing sha256: prefix: %s", h1)
	}
	if len(h1) != len("sha256:")+64 {
		t.Errorf("hash unexpected length: got %d", len(h1))
	}
}

func TestCanonicalHash_SensitiveToContent(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	h1, _ := CanonicalHash(doc)

	doc.Engagement.Customer = "Different Corp"
	h2, _ := CanonicalHash(doc)

	if h1 == h2 {
		t.Error("hash should differ when content differs")
	}
}

func TestCanonical_NilDoc(t *testing.T) {
	_, err := Canonical(nil)
	if err == nil {
		t.Fatal("expected error on nil doc")
	}
}
