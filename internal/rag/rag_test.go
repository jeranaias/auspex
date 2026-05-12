package rag

import (
	"context"
	"strings"
	"testing"
)

func TestNoopRetriever_ReturnsEmpty(t *testing.T) {
	r := NoopRetriever{}
	got, err := r.Retrieve(context.Background(), RetrievalQuery{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty result, got %d snippets", len(got))
	}
}

func TestStubRetriever_LicenseFilter(t *testing.T) {
	r := &StubRetriever{
		Snippets: []Snippet{
			{Title: "permissive", License: "apache-2.0"},
			{Title: "cc-by", License: "cc-by"},
			{Title: "viral", License: "agpl-3.0"},
		},
	}
	got, err := r.Retrieve(context.Background(), RetrievalQuery{
		MaxSnippets:      10,
		LicenseAllowlist: []string{"apache-2.0", "cc-by"},
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 snippets, got %d", len(got))
	}
	for _, s := range got {
		if s.License == "agpl-3.0" {
			t.Errorf("agpl-3.0 should be filtered out; got %v", s)
		}
	}
}

func TestStubRetriever_MaxSnippetsCap(t *testing.T) {
	r := &StubRetriever{
		Snippets: []Snippet{
			{Title: "one"},
			{Title: "two"},
			{Title: "three"},
		},
	}
	got, err := r.Retrieve(context.Background(), RetrievalQuery{MaxSnippets: 2})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("expected 2 (cap), got %d", len(got))
	}
}

func TestStubRetriever_DefaultsTo5(t *testing.T) {
	snips := make([]Snippet, 10)
	for i := range snips {
		snips[i] = Snippet{Title: "x"}
	}
	r := &StubRetriever{Snippets: snips}
	got, err := r.Retrieve(context.Background(), RetrievalQuery{})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(got) != 5 {
		t.Errorf("expected default 5, got %d", len(got))
	}
}

func TestFormatForStrategist_EmptyReturnsEmpty(t *testing.T) {
	if s := FormatForStrategist(nil); s != "" {
		t.Errorf("empty input should return empty string, got %q", s)
	}
}

func TestFormatForStrategist_IncludesProvenance(t *testing.T) {
	s := FormatForStrategist([]Snippet{
		{
			Title:     "Kerberoasting svc accounts on Active Directory",
			Author:    "test-author",
			SourceURL: "https://ctftime.org/writeup/12345",
			License:   "apache-2.0",
			Tags:      []string{"ad", "kerberos"},
			Summary:   "Use GetUserSPNs to dump SPN-bearing account TGS hashes",
		},
	})
	for _, want := range []string{
		"RELEVANT PAST WRITE-UPS",
		"Kerberoasting",
		"test-author",
		"https://ctftime.org/writeup/12345",
		"ad, kerberos",
		"GetUserSPNs",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("expected output to contain %q\nfull output:\n%s", want, s)
		}
	}
}
