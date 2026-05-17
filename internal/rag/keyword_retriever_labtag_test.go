package rag

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v0.4.32 lab-tagged retrieval: corpus records carry a `lab_tag`
// metadata field, and LoadKeywordRetrieverWithLabTags scopes the
// loaded index to records whose tag is empty/"generic" OR in the
// engagement's allowlist. Architectural fix for the false-positive
// class surfaced by the v0.4.31 local-lab regression -- blanket
// substring filtering dropped procedural knowledge (e.g. "10.30.0.128
// is the file server serving the public share") along with anchor
// literals.

func writeLabTaggedCorpus(t *testing.T, lines []string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "corpus.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write tagged corpus: %v", err)
	}
	return path
}

func TestLoadKeywordRetrieverWithLabTags_EmptyAllowlistKeepsAllRecords(t *testing.T) {
	corpus := writeLabTaggedCorpus(t, []string{
		`{"id":"r1","title":"AD","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"local-lab"}`,
		`{"id":"r2","title":"AD","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"goad-light"}`,
		`{"id":"r3","title":"AD","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"generic"}`,
		`{"id":"r4","title":"AD","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverWithLabTags(corpus, nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := len(r.records); got != 4 {
		t.Errorf("empty allowlist should keep all 4 records; got %d", got)
	}
	if got := r.LabTagExcludedCount(); got != 0 {
		t.Errorf("empty allowlist should exclude 0; got %d", got)
	}
	if got := r.LabTagAllowlist(); got != nil {
		t.Errorf("empty allowlist should return nil from accessor; got %v", got)
	}
}

func TestLoadKeywordRetrieverWithLabTags_AllowlistKeepsMatchingTagsPlusGenericAndUntagged(t *testing.T) {
	corpus := writeLabTaggedCorpus(t, []string{
		`{"id":"r1","title":"local AD chain","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"local-lab"}`,
		`{"id":"r2","title":"goad chain","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"goad-light"}`,
		`{"id":"r3","title":"generic ad takeover","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"generic"}`,
		`{"id":"r4","title":"untagged CTF chain","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
	})
	r, err := LoadKeywordRetrieverWithLabTags(corpus, []string{"local-lab"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	// Expected retained: r1 (local-lab), r3 (generic), r4 (untagged-treated-as-generic)
	// Expected dropped: r2 (goad-light, not in allowlist)
	if got := len(r.records); got != 3 {
		t.Errorf("expected 3 records retained (local-lab + generic + untagged); got %d", got)
	}
	if got := r.LabTagExcludedCount(); got != 1 {
		t.Errorf("expected 1 record excluded (goad-light); got %d", got)
	}
	ids := map[string]bool{}
	for _, rec := range r.records {
		ids[rec.ID] = true
	}
	if !ids["r1"] || !ids["r3"] || !ids["r4"] {
		t.Errorf("expected r1, r3, r4 retained; got %v", ids)
	}
	if ids["r2"] {
		t.Errorf("expected r2 (goad-light) excluded; got retained")
	}
}

func TestLoadKeywordRetrieverWithLabTags_MultipleTagsInAllowlist(t *testing.T) {
	corpus := writeLabTaggedCorpus(t, []string{
		`{"id":"r1","title":"local","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"local-lab"}`,
		`{"id":"r2","title":"goad","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"goad-light"}`,
		`{"id":"r3","title":"htb","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"htb-pro-lab"}`,
	})
	r, err := LoadKeywordRetrieverWithLabTags(corpus, []string{"local-lab", "goad-light"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := len(r.records); got != 2 {
		t.Errorf("expected 2 (local-lab + goad-light); got %d", got)
	}
	if got := r.LabTagExcludedCount(); got != 1 {
		t.Errorf("expected 1 excluded (htb); got %d", got)
	}
}

func TestLoadKeywordRetrieverWithLabTags_CaseInsensitive(t *testing.T) {
	corpus := writeLabTaggedCorpus(t, []string{
		`{"id":"r1","title":"x","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"Local-Lab"}`,
		`{"id":"r2","title":"x","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"GOAD-LIGHT"}`,
	})
	r, err := LoadKeywordRetrieverWithLabTags(corpus, []string{"LOCAL-LAB"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := len(r.records); got != 1 {
		t.Errorf("case-insensitive: expected 1 retained; got %d", got)
	}
}

func TestLoadKeywordRetriever_BackwardCompatNoLabTagFiltering(t *testing.T) {
	corpus := writeLabTaggedCorpus(t, []string{
		`{"id":"r1","title":"x","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"local-lab"}`,
		`{"id":"r2","title":"x","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"goad-light"}`,
	})
	r, err := LoadKeywordRetriever(corpus)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := len(r.records); got != 2 {
		t.Errorf("backward-compat path should keep all tagged records; got %d", got)
	}
}

func TestKeywordRetriever_Stats_ReportsLabTagAllowlistAndDistribution(t *testing.T) {
	corpus := writeLabTaggedCorpus(t, []string{
		`{"id":"r1","title":"local","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"local-lab"}`,
		`{"id":"r2","title":"generic","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"generic"}`,
		`{"id":"r3","title":"untagged","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex"}`,
		`{"id":"r4","title":"goad","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"goad-light"}`,
	})
	r, err := LoadKeywordRetrieverWithLabTags(corpus, []string{"local-lab"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	stats := r.Stats()
	if !strings.Contains(stats, "lab-tag-allowlist=[local-lab]") {
		t.Errorf("Stats() should echo allowlist; got %q", stats)
	}
	if !strings.Contains(stats, "excluded=1") {
		t.Errorf("Stats() should report excluded=1; got %q", stats)
	}
	// Untagged record is bucketed as "generic" for reporting symmetry.
	if !strings.Contains(stats, "generic=2") {
		t.Errorf("Stats() should report generic=2 (explicit + untagged); got %q", stats)
	}
	if !strings.Contains(stats, "local-lab=1") {
		t.Errorf("Stats() should report local-lab=1; got %q", stats)
	}
}

func TestKeywordRetriever_RetrieveSkipsExcludedLabTagsUnderAnyQuery(t *testing.T) {
	corpus := writeLabTaggedCorpus(t, []string{
		// local-lab record -- excluded when allowlist is [goad-light].
		`{"id":"local","title":"AD takeover chain (EXAMPLE.LOCAL) ending in pass-the-hash","tags":["ad","kerberoast"],"prompt":"AD takeover","completion":"netexec smb 10.20.0.10 --users; svc_sql:Summer2025! captured from README","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"local-lab"}`,
		// generic record -- always retained.
		`{"id":"generic","title":"generic AD takeover chain","tags":["ad","kerberoast"],"prompt":"AD takeover","completion":"discover users via LDAP enum before any credentialed attempt","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"generic"}`,
	})
	r, err := LoadKeywordRetrieverWithLabTags(corpus, []string{"goad-light"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := len(r.records); got != 1 {
		t.Fatalf("expected 1 record retained (generic only); got %d", got)
	}
	snips, err := r.Retrieve(context.Background(), RetrievalQuery{
		Category:    "ad_takeover",
		MaxSnippets: 5,
	})
	if err != nil {
		t.Fatalf("retrieve: %v", err)
	}
	for _, s := range snips {
		if strings.Contains(strings.ToLower(s.Title), "example.local") {
			t.Errorf("retrieved snippet leaked excluded lab_tag record: %q", s.Title)
		}
		if strings.Contains(strings.ToLower(s.Summary), "summer2025!") {
			t.Errorf("retrieved snippet leaked excluded local-lab credential: %q", s.Summary)
		}
	}
}

func TestKeywordRetriever_LabTagDistribution_AccessorReturnsCopy(t *testing.T) {
	corpus := writeLabTaggedCorpus(t, []string{
		`{"id":"r1","title":"x","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"local-lab"}`,
		`{"id":"r2","title":"x","prompt":"x","completion":"y","license":"apache-2.0","source_url":"local","author":"auspex","lab_tag":"generic"}`,
	})
	r, err := LoadKeywordRetrieverWithLabTags(corpus, []string{"local-lab"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	dist := r.LabTagDistribution()
	if dist["local-lab"] != 1 || dist["generic"] != 1 {
		t.Errorf("expected local-lab=1, generic=1; got %v", dist)
	}
	// Mutating the returned map must not affect internal state.
	dist["MUTATED"] = 999
	if _, ok := r.labTagDistribution["MUTATED"]; ok {
		t.Errorf("LabTagDistribution() returned a live reference; should be a copy")
	}
}
