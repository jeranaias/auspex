package rag

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

func writeCorpus(t *testing.T, dir, name string, lines []string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	return p
}

func TestKeywordRetrieverEmpty(t *testing.T) {
	dir := t.TempDir()
	p := writeCorpus(t, dir, "empty.jsonl", []string{""})
	r, err := LoadKeywordRetriever(p)
	if err != nil {
		t.Fatalf("load empty: %v", err)
	}
	out, err := r.Retrieve(context.Background(), RetrievalQuery{})
	if err != nil {
		t.Fatalf("retrieve: %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("expected 0 snippets, got %d", len(out))
	}
}

func TestKeywordRetrieverRanksByTopicMatch(t *testing.T) {
	dir := t.TempDir()
	lines := []string{
		`{"id":"a","source_url":"https://example.com/a","author":"Alice","license":"apache-2.0","tags":["web","sqli"],"title":"sqli-webapp","prompt":"engagement_category: ctf\n\nweb SQL injection challenge with login form","completion":"Use sqlmap to dump users table; the flag is in users.notes."}`,
		`{"id":"b","source_url":"https://example.com/b","author":"Bob","license":"apache-2.0","tags":["crypto","rsa"],"title":"rsa-weak","prompt":"engagement_category: ctf\n\nRSA with shared modulus; recover the plaintext","completion":"Implement common-modulus attack; the flag is encrypted with N twice."}`,
		`{"id":"c","source_url":"https://example.com/c","author":"Carol","license":"apache-2.0","tags":["ad","kerberos"],"title":"kerberoast","prompt":"engagement_category: ctf\n\nKerberoast service accounts and crack TGS hashes","completion":"netexec to enumerate SPNs, impacket-GetUserSPNs to roast, hashcat -m 13100 to crack."}`,
	}
	p := writeCorpus(t, dir, "rank.jsonl", lines)
	r, err := LoadKeywordRetriever(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	q := RetrievalQuery{
		Category:    "AD",
		MaxSnippets: 3,
		Findings: []wrapper.Finding{
			{Kind: "kerberoast_hash", Detail: map[string]any{
				"hash": "$krb5tgs$23$*svc_sql*",
				"spn":  "MSSQLSvc/sql.example.local",
			}},
			{Kind: "smb_signing_disabled", Detail: map[string]any{
				"target": "10.0.0.10",
			}},
		},
	}
	out, err := r.Retrieve(context.Background(), q)
	if err != nil {
		t.Fatalf("retrieve: %v", err)
	}
	if len(out) == 0 {
		t.Fatalf("expected at least 1 snippet")
	}
	if out[0].Title != "kerberoast" {
		t.Errorf("expected kerberoast to rank top, got %q (full ranking: %v)",
			out[0].Title, titles(out))
	}
	if out[0].SimilarityScore <= 0 || out[0].SimilarityScore > 1.0001 {
		t.Errorf("similarity score out of range: %v", out[0].SimilarityScore)
	}
}

func TestKeywordRetrieverLicenseFilter(t *testing.T) {
	dir := t.TempDir()
	lines := []string{
		`{"id":"a","source_url":"x","author":"a","license":"apache-2.0","tags":["web"],"title":"alpha","prompt":"sqli login","completion":"sqlmap dump"}`,
		`{"id":"b","source_url":"x","author":"a","license":"GPL-3.0","tags":["web"],"title":"beta","prompt":"sqli login","completion":"sqlmap dump"}`,
	}
	p := writeCorpus(t, dir, "lic.jsonl", lines)
	r, err := LoadKeywordRetriever(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	q := RetrievalQuery{
		MaxSnippets:      5,
		LicenseAllowlist: []string{"apache-2.0"},
		Findings: []wrapper.Finding{
			{Kind: "sqli_attempt", Detail: map[string]any{"endpoint": "/login"}},
		},
	}
	out, err := r.Retrieve(context.Background(), q)
	if err != nil {
		t.Fatalf("retrieve: %v", err)
	}
	for _, s := range out {
		if strings.EqualFold(s.License, "gpl-3.0") {
			t.Errorf("license filter leaked GPL record: %+v", s)
		}
	}
}

func TestKeywordRetrieverStats(t *testing.T) {
	dir := t.TempDir()
	lines := []string{
		`{"id":"a","source_url":"x","author":"a","license":"apache-2.0","tags":["web"],"title":"a","prompt":"prompt a","completion":"completion alpha beta"}`,
		`{"id":"b","source_url":"x","author":"a","license":"mit","tags":["crypto"],"title":"b","prompt":"prompt b","completion":"completion gamma delta"}`,
	}
	p := writeCorpus(t, dir, "stats.jsonl", lines)
	r, err := LoadKeywordRetriever(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	s := r.Stats()
	if !strings.Contains(s, "apache-2.0=1") || !strings.Contains(s, "mit=1") {
		t.Errorf("stats missing per-license counts: %q", s)
	}
	if !strings.Contains(s, "2 records") {
		t.Errorf("stats missing record count: %q", s)
	}
}

func titles(snips []Snippet) []string {
	var out []string
	for _, s := range snips {
		out = append(out, s.Title)
	}
	return out
}
