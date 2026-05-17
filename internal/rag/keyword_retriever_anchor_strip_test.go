package rag

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v0.4.31 Phase B anchor-strip tests. Confirms that
// LoadKeywordRetrieverFiltered drops records matching ANY of the
// configured patterns (case-insensitive across
// Title+Tags+Prompt+Completion) and that the dropped records cannot
// be returned by Retrieve under any query.

// writeTestCorpus is a helper that emits a small jsonl corpus to a
// temp file and returns the path. Each record is a corpusRecord-shape
// JSON object.
func writeTestCorpus(t *testing.T, lines []string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "corpus.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write test corpus: %v", err)
	}
	return path
}

func TestLoadKeywordRetrieverFiltered_DropsRecordsMatchingTitlePattern(t *testing.T) {
	corpus := writeTestCorpus(t, []string{
		`{"id":"r1","title":"AD takeover chain (EXAMPLE.LOCAL) ending in pass-the-hash","tags":["ad","kerberoast"],"prompt":"go for it","completion":"netexec --users","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		`{"id":"r2","title":"web SQLi extraction","tags":["web"],"prompt":"find SQLi","completion":"sqlmap -u ...","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverFiltered(corpus, []string{"EXAMPLE.LOCAL"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r.ExcludedCount(); got != 1 {
		t.Errorf("expected 1 record excluded, got %d", got)
	}
	if got := len(r.records); got != 1 {
		t.Errorf("expected 1 indexed record, got %d", got)
	}
	if r.records[0].ID != "r2" {
		t.Errorf("expected r2 (web SQLi) to survive, got %q", r.records[0].ID)
	}
}

func TestLoadKeywordRetrieverFiltered_CaseInsensitivePatternMatch(t *testing.T) {
	corpus := writeTestCorpus(t, []string{
		`{"id":"r1","title":"AD takeover (Example.Local)","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		`{"id":"r2","title":"web SQLi","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverFiltered(corpus, []string{"example.local"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r.ExcludedCount(); got != 1 {
		t.Errorf("case-insensitive: expected 1 excluded, got %d", got)
	}
}

func TestLoadKeywordRetrieverFiltered_DropsByCompletionMatch(t *testing.T) {
	corpus := writeTestCorpus(t, []string{
		`{"id":"r1","title":"AD","prompt":"x","completion":"netexec --user svc_sql --pass Summer2025! 10.20.0.10","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		`{"id":"r2","title":"AD","prompt":"x","completion":"netexec --user generic_admin --pass changeit 10.30.0.5","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverFiltered(corpus, []string{"svc_sql", "Summer2025!"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r.ExcludedCount(); got != 1 {
		t.Errorf("expected 1 record excluded by completion match, got %d", got)
	}
}

func TestLoadKeywordRetrieverFiltered_MultiplePatternsAreOR(t *testing.T) {
	corpus := writeTestCorpus(t, []string{
		`{"id":"r1","title":"foo","prompt":"contains EXAMPLE.LOCAL anchor","completion":"x","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		`{"id":"r2","title":"bar","prompt":"contains 10.20.0.10 anchor","completion":"x","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		`{"id":"r3","title":"baz","prompt":"contains nothing special","completion":"x","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverFiltered(corpus, []string{"EXAMPLE.LOCAL", "10.20.0.10"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r.ExcludedCount(); got != 2 {
		t.Errorf("expected 2 records excluded by OR-match, got %d", got)
	}
	if r.records[0].ID != "r3" {
		t.Errorf("expected r3 to survive, got %q", r.records[0].ID)
	}
}

func TestLoadKeywordRetrieverFiltered_EmptyPatternsLoadsFullCorpus(t *testing.T) {
	corpus := writeTestCorpus(t, []string{
		`{"id":"r1","title":"AD","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		`{"id":"r2","title":"web","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverFiltered(corpus, nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r.ExcludedCount(); got != 0 {
		t.Errorf("nil patterns: expected 0 excluded, got %d", got)
	}
	if got := len(r.records); got != 2 {
		t.Errorf("nil patterns: expected 2 records loaded, got %d", got)
	}
}

func TestLoadKeywordRetriever_BackwardCompatibleLoadsAllRecords(t *testing.T) {
	corpus := writeTestCorpus(t, []string{
		`{"id":"r1","title":"AD takeover (EXAMPLE.LOCAL)","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		`{"id":"r2","title":"web SQLi","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetriever(corpus)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r.ExcludedCount(); got != 0 {
		t.Errorf("backward-compat path should not filter; got %d excluded", got)
	}
	if got := len(r.records); got != 2 {
		t.Errorf("backward-compat path should load both; got %d", got)
	}
}

func TestKeywordRetriever_RetrieveSkipsExcludedRecordsUnderAnyQuery(t *testing.T) {
	corpus := writeTestCorpus(t, []string{
		// EXAMPLE.LOCAL anchor record -- should be excluded.
		`{"id":"anchor","title":"AD takeover chain (EXAMPLE.LOCAL) ending in pass-the-hash","tags":["ad","kerberoast","pth"],"prompt":"AD takeover","completion":"netexec smb 10.20.0.10 --users (null session) then GetUserSPNs.py --no-pass example.local/svc_sql -dc-ip 10.20.0.10 captures hash for Summer2025!","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		// Generic AD record -- should survive.
		`{"id":"generic","title":"AD takeover generic chain","tags":["ad","kerberoast","pth"],"prompt":"AD takeover","completion":"discover real users via LDAP enumeration before any credentialed attempt","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverFiltered(corpus, []string{"EXAMPLE.LOCAL", "svc_sql", "Summer2025!"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r.ExcludedCount(); got != 1 {
		t.Fatalf("expected anchor record excluded; got %d", got)
	}
	// A query that BM25 would otherwise top-match against the anchor
	// record (it explicitly mentions EXAMPLE.LOCAL + svc_sql tokens)
	// MUST NOT return that record because it was excluded at load.
	q := RetrievalQuery{
		Category:    "ad_takeover",
		MaxSnippets: 5,
	}
	snips, err := r.Retrieve(context.Background(), q)
	if err != nil {
		t.Fatalf("retrieve: %v", err)
	}
	for _, s := range snips {
		if strings.Contains(strings.ToLower(s.Title), "example.local") ||
			strings.Contains(strings.ToLower(s.Summary), "svc_sql") ||
			strings.Contains(strings.ToLower(s.Summary), "summer2025!") {
			t.Errorf("retrieved snippet contained excluded anchor literal: title=%q summary=%q",
				s.Title, s.Summary)
		}
	}
}

func TestKeywordRetriever_Stats_ReportsExcludedCountAndPatterns(t *testing.T) {
	corpus := writeTestCorpus(t, []string{
		`{"id":"r1","title":"AD (EXAMPLE.LOCAL)","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		`{"id":"r2","title":"web","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverFiltered(corpus, []string{"example.local"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	stats := r.Stats()
	if !strings.Contains(stats, "anchor-strip") {
		t.Errorf("Stats() should mention anchor-strip when patterns active; got %q", stats)
	}
	if !strings.Contains(stats, "1 records excluded") {
		t.Errorf("Stats() should report 1 excluded; got %q", stats)
	}
	if !strings.Contains(stats, "example.local") {
		t.Errorf("Stats() should echo the pattern; got %q", stats)
	}
}

func TestKeywordRetriever_ExcludePatterns_ReturnsCopy(t *testing.T) {
	corpus := writeTestCorpus(t, []string{
		`{"id":"r1","title":"x","prompt":"y","completion":"z","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverFiltered(corpus, []string{"foo", "bar"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got := r.ExcludePatterns()
	if len(got) != 2 {
		t.Fatalf("expected 2 patterns, got %d", len(got))
	}
	// Mutating returned slice must not affect internal state.
	got[0] = "MUTATED"
	if r.excludePatterns[0] == "MUTATED" {
		t.Errorf("ExcludePatterns() should return a copy; internal state was mutated")
	}
}
