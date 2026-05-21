package rag

import (
	"context"
	"os"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// TestKeywordRetrieverRealCorpus exercises the retriever against the
// Phase 4 corpus jsonl on disk. Skipped if the corpus file is not
// present (CI runs without rigrun mounts).
func TestKeywordRetrieverRealCorpus(t *testing.T) {
	for _, p := range []string{
		"/data/rigrun/auspex/python/sft/corpus/v3.jsonl",
		"../../python/sft/corpus/v3.jsonl",
	} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		r, err := LoadKeywordRetriever(p)
		if err != nil {
			t.Fatalf("load real corpus %s: %v", p, err)
		}
		t.Logf("loaded: %s", r.Stats())

		// AD-flavored query.
		out, err := r.Retrieve(context.Background(), RetrievalQuery{
			Category:    "AD",
			MaxSnippets: 3,
			Findings: []wrapper.Finding{
				{Kind: "kerberoast_hash", Detail: map[string]any{
					"hash": "$krb5tgs$23$",
					"spn":  "MSSQLSvc/sql.example.local",
				}},
				{Kind: "smb_signing_disabled", Detail: map[string]any{
					"target": "10.20.0.10",
				}},
			},
		})
		if err != nil {
			t.Fatalf("retrieve: %v", err)
		}
		t.Logf("AD query returned %d snippets", len(out))
		for i, s := range out {
			t.Logf("  [%d] sim=%.3f license=%s title=%s",
				i, s.SimilarityScore, s.License, s.Title)
		}

		// Web-flavored query.
		out2, err := r.Retrieve(context.Background(), RetrievalQuery{
			Category:    "Web",
			MaxSnippets: 3,
			Findings: []wrapper.Finding{
				{Kind: "http_endpoint_discovered", Detail: map[string]any{
					"url":    "http://victim:1337/api/secret",
					"method": "GET",
					"server": "Apache",
				}},
			},
		})
		if err != nil {
			t.Fatalf("retrieve web: %v", err)
		}
		t.Logf("Web query returned %d snippets", len(out2))
		for i, s := range out2 {
			t.Logf("  [%d] sim=%.3f license=%s title=%s",
				i, s.SimilarityScore, s.License, s.Title)
		}
		return
	}
	t.Skip("real corpus not present; skipping demo")
}
