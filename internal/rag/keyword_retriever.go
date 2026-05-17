// Package rag -- Phase 3 production retriever (keyword/BM25-flavored).
//
// KeywordRetriever loads the Phase 4 corpus jsonl directly and ranks
// records by token-overlap against the query findings + category.
// This is the minimum-viable production Retriever -- no external
// embedding service, no separate index step, no vector DB. The full
// nomic-embed-text + cosine-similarity Retriever is a follow-on with
// the same interface (see retriever upgrade plan in package docs).
//
// Federally-defensible properties carried forward:
//   * the corpus jsonl carries source_url + author + license per record
//     -- those fields propagate into emitted Snippets unchanged
//   * tokenization is deterministic + auditable -- the same query
//     always returns the same ranked set against the same corpus
//   * no network calls at retrieve time

package rag

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"unicode"
)

// corpusRecord is one row of the Phase 4 corpus jsonl. Fields mirror
// python/sft/corpus-prep.py:WriteupRecord.to_training_example().
type corpusRecord struct {
	ID         string   `json:"id"`
	SourceURL  string   `json:"source_url"`
	Author     string   `json:"author"`
	License    string   `json:"license"`
	Tags       []string `json:"tags"`
	Title      string   `json:"title"`
	Difficulty string   `json:"difficulty"`
	Prompt     string   `json:"prompt"`
	Completion string   `json:"completion"`
	// LabTag is the v0.4.32 engagement-scoped retrieval primitive:
	// records are tagged with the lab substrate they describe so that
	// an engagement against substrate X retrieves only records tagged
	// "generic" or "X" -- never records tagged with a different lab's
	// specifics. This is the architectural fix for the false-positive
	// class surfaced by the v0.4.31 local-lab regression (Path 1
	// findings -- demos/v0.4-goad/N5-RELIABILITY-AND-REGRESSION.md):
	// blanket substring-filtering dropped procedural knowledge along
	// with anchor literals. Lab-tagging lets the operator scope which
	// substrate's knowledge is in the prior pool per engagement.
	// Empty/missing tag is treated as "generic" (always retrievable).
	LabTag string `json:"lab_tag,omitempty"`
	// tokens is the lowercased, stopword-filtered token bag derived from
	// (title, tags, prompt, completion). Populated at load time.
	tokens map[string]int
	// length is the total token count (for BM25 length normalization).
	length int
}

// KeywordRetriever indexes a Phase 4 corpus jsonl and serves top-K
// matches by BM25-flavored token overlap.
type KeywordRetriever struct {
	records []corpusRecord

	// avgDocLen is the average token count per record, used by BM25.
	avgDocLen float64

	// docFreq counts how many records contain each token (DF).
	docFreq map[string]int

	// k1 / b are the BM25 hyperparameters. Defaults: k1=1.5, b=0.75.
	k1 float64
	b  float64

	// labTagAllowlist is the v0.4.32 engagement-scoped retrieval
	// primitive: only records whose lab_tag is in this set (or whose
	// lab_tag is empty/"generic") are kept in the index. Empty
	// allowlist disables the filter -- backward compatible with
	// pre-v0.4.32 callers. Populated by LoadKeywordRetrieverWithLabTags
	// for audit visibility via Stats().
	labTagAllowlist []string

	// labTagExcludedCount is the number of corpus records dropped at
	// load time because their lab_tag was not in labTagAllowlist.
	// Reported in Stats() so the operator (and AOs replaying the
	// engagement) can verify the engagement-scoped retrieval state.
	labTagExcludedCount int

	// labTagDistribution counts retained records per lab_tag after
	// filtering. Reported in Stats(). Empty lab_tag is bucketed as
	// "generic" for reporting symmetry.
	labTagDistribution map[string]int
}

// LoadKeywordRetriever reads the corpus jsonl at path and returns an
// indexed KeywordRetriever ready to serve Retrieve() calls.
//
// Backward-compatible -- no lab-tag filtering. Use
// LoadKeywordRetrieverWithLabTags to scope an engagement to a specific
// substrate's records (v0.4.32 engagement-scoped retrieval primitive).
func LoadKeywordRetriever(path string) (*KeywordRetriever, error) {
	return LoadKeywordRetrieverWithLabTags(path, nil)
}

// LoadKeywordRetrieverWithLabTags reads the corpus jsonl at path and
// returns an indexed KeywordRetriever that ONLY contains records whose
// lab_tag is in allowedLabTags (or is empty / "generic", which are
// always allowed). Used to scope an engagement to one or more substrate
// archetypes so its retrieval prior does not pull lab-specific
// procedural knowledge from a different substrate.
//
// v0.4.32 fixes the false-positive class surfaced by the v0.4.31
// local-lab regression: substring-based exclude-contains filters
// dropped procedural knowledge (e.g. "10.30.0.128 is the file server
// serving the public share") along with anchor literals. Tagging at
// the record level lets us scope cleanly per engagement.
//
// Semantics:
//   - allowedLabTags == nil or empty: filter DISABLED, all records
//     loaded (backward compatible with LoadKeywordRetriever).
//   - allowedLabTags != nil: a record is retained iff
//     (rec.LabTag is "" OR "generic") OR (rec.LabTag in allowedLabTags),
//     case-insensitive. The empty/"generic" treatment means the
//     operator does not have to tag every record -- untagged records
//     default to substrate-agnostic and are always retrievable.
//   - tag matching is case-insensitive but emits canonical (lowercase)
//     values in Stats().
//
// Federally-defensible posture preserved: per-record SourceURL /
// Author / License unchanged; tag is metadata, not content; the
// allowlist set + retained per-tag counts are emitted in Stats() for
// AO replay audit.
func LoadKeywordRetrieverWithLabTags(path string, allowedLabTags []string) (*KeywordRetriever, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("rag: open corpus %s: %w", path, err)
	}
	defer f.Close()

	// Normalize allowlist. Empty -> filter disabled.
	allow := make(map[string]bool, len(allowedLabTags))
	for _, t := range allowedLabTags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		allow[t] = true
	}
	filterActive := len(allow) > 0

	r := &KeywordRetriever{
		docFreq:            map[string]int{},
		k1:                 1.5,
		b:                  0.75,
		labTagDistribution: map[string]int{},
	}
	if filterActive {
		r.labTagAllowlist = make([]string, 0, len(allow))
		for t := range allow {
			r.labTagAllowlist = append(r.labTagAllowlist, t)
		}
		sort.Strings(r.labTagAllowlist)
	}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1<<20), 16<<20) // 16 MiB max line
	totalTokens := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec corpusRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, fmt.Errorf("rag: parse corpus line: %w", err)
		}
		recTag := strings.ToLower(strings.TrimSpace(rec.LabTag))
		canonicalTag := recTag
		if canonicalTag == "" {
			canonicalTag = "generic"
		}
		if filterActive {
			// Empty/generic always allowed (substrate-agnostic). Other
			// tags must be in the allowlist.
			if !(recTag == "" || recTag == "generic" || allow[recTag]) {
				r.labTagExcludedCount++
				continue
			}
		}
		r.labTagDistribution[canonicalTag]++
		rec.tokens = tokenize(rec.Title + " " + strings.Join(rec.Tags, " ") +
			" " + rec.Prompt + " " + rec.Completion)
		for tok := range rec.tokens {
			r.docFreq[tok]++
		}
		for _, n := range rec.tokens {
			rec.length += n
		}
		totalTokens += rec.length
		r.records = append(r.records, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("rag: scan corpus: %w", err)
	}
	if len(r.records) > 0 {
		r.avgDocLen = float64(totalTokens) / float64(len(r.records))
	}
	return r, nil
}

// stopwords is a small English + CTF-specific stopword set. Tokens in
// this set are dropped during tokenize() because they carry little
// retrieval signal.
var stopwords = map[string]bool{
	"the": true, "a": true, "an": true, "and": true, "or": true, "but": true,
	"if": true, "in": true, "on": true, "at": true, "to": true, "for": true,
	"of": true, "with": true, "by": true, "from": true, "is": true, "are": true,
	"was": true, "were": true, "be": true, "been": true, "being": true,
	"have": true, "has": true, "had": true, "do": true, "does": true, "did": true,
	"will": true, "would": true, "could": true, "should": true, "may": true,
	"this": true, "that": true, "these": true, "those": true, "it": true,
	"as": true, "you": true, "your": true, "we": true, "our": true,
	// CTF-generic boilerplate
	"challenge": true, "flag": true, "ctf": true, "solve": true, "task": true,
	"problem": true, "solution": true, "step": true, "steps": true,
}

// tokenize splits text into lowercase tokens, drops stopwords + 1-char
// tokens, and returns a frequency map. Deterministic; no Unicode
// surprises in normal ASCII content.
func tokenize(text string) map[string]int {
	out := map[string]int{}
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := strings.ToLower(cur.String())
		cur.Reset()
		if len(tok) < 2 {
			return
		}
		if stopwords[tok] {
			return
		}
		out[tok]++
	}
	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// queryTokens builds the token set for a RetrievalQuery from the
// detected category + each finding's kind + key detail fields.
func queryTokens(q RetrievalQuery) map[string]int {
	var sb strings.Builder
	if q.Category != "" {
		sb.WriteString(q.Category)
		sb.WriteRune(' ')
	}
	for _, f := range q.Findings {
		sb.WriteString(f.Kind)
		sb.WriteRune(' ')
		// Pull free-text fields from detail map. This is a best-effort
		// keyword extraction; structured fields contribute their own
		// names too.
		for k, v := range f.Detail {
			sb.WriteString(k)
			sb.WriteRune(' ')
			switch vv := v.(type) {
			case string:
				sb.WriteString(vv)
				sb.WriteRune(' ')
			case []interface{}:
				for _, e := range vv {
					if es, ok := e.(string); ok {
						sb.WriteString(es)
						sb.WriteRune(' ')
					}
				}
			}
		}
	}
	return tokenize(sb.String())
}

// score returns the BM25 score for a record given the query token map.
func (r *KeywordRetriever) score(rec *corpusRecord, qtoks map[string]int) float64 {
	if rec.length == 0 || r.avgDocLen == 0 {
		return 0
	}
	N := float64(len(r.records))
	dl := float64(rec.length)
	var s float64
	for qt := range qtoks {
		tf, ok := rec.tokens[qt]
		if !ok {
			continue
		}
		df := float64(r.docFreq[qt])
		// BM25 IDF (Robertson-Sparck-Jones).
		idf := math.Log((N-df+0.5)/(df+0.5) + 1.0)
		tfNum := float64(tf) * (r.k1 + 1.0)
		tfDen := float64(tf) + r.k1*(1.0-r.b+r.b*dl/r.avgDocLen)
		s += idf * tfNum / tfDen
	}
	return s
}

// Retrieve implements Retriever for KeywordRetriever.
func (r *KeywordRetriever) Retrieve(_ context.Context, q RetrievalQuery) ([]Snippet, error) {
	if r == nil {
		return nil, errors.New("rag: KeywordRetriever is nil")
	}
	if len(r.records) == 0 {
		return nil, nil
	}
	cap := q.MaxSnippets
	if cap == 0 {
		cap = 5
	}
	allow := map[string]bool{}
	for _, l := range q.LicenseAllowlist {
		allow[strings.ToLower(l)] = true
	}

	qtoks := queryTokens(q)
	if len(qtoks) == 0 {
		return nil, nil
	}

	type scored struct {
		rec   *corpusRecord
		score float64
	}
	var pool []scored
	maxScore := 0.0
	for i := range r.records {
		rec := &r.records[i]
		if len(allow) > 0 && !allow[strings.ToLower(rec.License)] {
			continue
		}
		s := r.score(rec, qtoks)
		if s <= 0 {
			continue
		}
		pool = append(pool, scored{rec: rec, score: s})
		if s > maxScore {
			maxScore = s
		}
	}
	sort.Slice(pool, func(i, j int) bool { return pool[i].score > pool[j].score })
	if len(pool) > cap {
		pool = pool[:cap]
	}

	out := make([]Snippet, 0, len(pool))
	for _, sc := range pool {
		sim := 0.0
		if maxScore > 0 {
			sim = sc.score / maxScore
		}
		// Tweak 3: at very high similarity we keep the FULL completion so
		// the Strategist sees the actual solver code, not a 600-char
		// paraphrase. Below the threshold we truncate as before. The
		// upper cap (~20 KB) keeps even worst-case completions inside
		// the model's context window.
		summary := sc.rec.Completion
		var cap int
		switch {
		case sim >= 0.95:
			cap = 20000
		case sim >= 0.80:
			cap = 4000
		default:
			cap = 600
		}
		if len(summary) > cap {
			summary = summary[:cap] + "..."
		}
		out = append(out, Snippet{
			SourceURL:       sc.rec.SourceURL,
			Author:          sc.rec.Author,
			License:         sc.rec.License,
			Title:           sc.rec.Title,
			Summary:         summary,
			SimilarityScore: sim,
			Tags:            append([]string(nil), sc.rec.Tags...),
		})
	}
	return out, nil
}

// Stats returns a human-readable summary of the loaded corpus. Used
// in startup logs + the auspex-control healthz response. When a lab-tag
// allowlist is active (v0.4.32 engagement-scoped retrieval), the
// allowlist + retained-per-tag distribution + excluded count are also
// reported so the operator (and AOs replaying the engagement) can
// verify which substrate's knowledge entered the retrieval prior.
func (r *KeywordRetriever) Stats() string {
	if r == nil || len(r.records) == 0 {
		return "rag: keyword retriever empty"
	}
	licenses := map[string]int{}
	for _, rec := range r.records {
		licenses[rec.License]++
	}
	var parts []string
	for l, n := range licenses {
		parts = append(parts, fmt.Sprintf("%s=%d", l, n))
	}
	sort.Strings(parts)
	base := fmt.Sprintf("rag: %d records, avg_doc_len=%.0f, vocab=%d, %s",
		len(r.records), r.avgDocLen, len(r.docFreq), strings.Join(parts, " "))
	if len(r.labTagAllowlist) > 0 {
		// Render per-tag retained-count in deterministic order.
		tags := make([]string, 0, len(r.labTagDistribution))
		for t := range r.labTagDistribution {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		var tagParts []string
		for _, t := range tags {
			tagParts = append(tagParts, fmt.Sprintf("%s=%d", t, r.labTagDistribution[t]))
		}
		base += fmt.Sprintf(" (lab-tag-allowlist=[%s] excluded=%d retained=[%s])",
			strings.Join(r.labTagAllowlist, ","),
			r.labTagExcludedCount,
			strings.Join(tagParts, " "))
	}
	return base
}

// LabTagAllowlist returns the configured allowlist as a copy. Empty
// means the filter was disabled. Used by audit-emission code in the
// control plane.
func (r *KeywordRetriever) LabTagAllowlist() []string {
	if r == nil || len(r.labTagAllowlist) == 0 {
		return nil
	}
	out := make([]string, len(r.labTagAllowlist))
	copy(out, r.labTagAllowlist)
	return out
}

// LabTagExcludedCount returns the number of corpus records dropped at
// load time because their lab_tag was not in the allowlist.
func (r *KeywordRetriever) LabTagExcludedCount() int {
	if r == nil {
		return 0
	}
	return r.labTagExcludedCount
}

// LabTagDistribution returns a copy of the retained-per-tag count map.
// Useful for verifying the engagement is retrieving from the substrate
// it expects (e.g. only "generic" + "local-lab" tags, no "goad-light").
func (r *KeywordRetriever) LabTagDistribution() map[string]int {
	if r == nil {
		return nil
	}
	out := make(map[string]int, len(r.labTagDistribution))
	for k, v := range r.labTagDistribution {
		out[k] = v
	}
	return out
}
