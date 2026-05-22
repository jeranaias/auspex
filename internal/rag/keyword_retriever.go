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
//
// v0.7 RAG fix: also accepts ShareGPT-format records (v21+ synthetic
// corpora produced by synthetic_corpus_gen.py and reference_solution_miner.py).
// ShareGPT records use {system, conversations:[{from,value}], ...}; the
// loader extracts the user-turn text into Prompt and assistant-turn text
// into Completion at parse time so the BM25 tokenizer sees content
// instead of empty strings (which produces vocab=0 silent-failure).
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

	// ShareGPT-format fields (v21+ synthetic corpora). The loader
	// extracts these into Prompt/Completion when the legacy fields
	// are empty. Both formats can coexist in the same corpus file.
	//
	// trajectory_id and instance_id are RawMessage because v21+ corpora
	// have shipped both string ("v23-1") and number (0, 42, ...) variants;
	// strict typing breaks loading. normalize() stringifies as needed.
	System         string          `json:"system,omitempty"`
	Conversations  []shareGPTTurn  `json:"conversations,omitempty"`
	InstanceID     json.RawMessage `json:"instance_id,omitempty"`
	TaskCategory   string          `json:"task_category,omitempty"`
	TrajectoryID   json.RawMessage `json:"trajectory_id,omitempty"`

	// tokens is the lowercased, stopword-filtered token bag derived from
	// (title, tags, prompt, completion). Populated at load time.
	tokens map[string]int
	// length is the total token count (for BM25 length normalization).
	length int
}

// shareGPTTurn is one turn of a ShareGPT conversation. The from field
// is one of {"system", "user", "assistant"}; value is the turn content.
type shareGPTTurn struct {
	From  string `json:"from"`
	Value string `json:"value"`
}

// normalize fills Prompt/Completion/Title/Tags/License from ShareGPT
// fields when the legacy fields are empty. Idempotent.
func (r *corpusRecord) normalize() {
	if r.Prompt == "" && len(r.Conversations) > 0 {
		var userParts, asstParts []string
		for _, t := range r.Conversations {
			switch t.From {
			case "user", "human":
				userParts = append(userParts, t.Value)
			case "assistant", "gpt":
				asstParts = append(asstParts, t.Value)
			}
		}
		r.Prompt = strings.Join(userParts, "\n\n")
		r.Completion = strings.Join(asstParts, "\n\n")
	}
	instStr := rawToString(r.InstanceID)
	trajStr := rawToString(r.TrajectoryID)
	if r.Title == "" {
		r.Title = instStr
		if r.Title == "" {
			r.Title = trajStr
		}
	}
	if len(r.Tags) == 0 && r.TaskCategory != "" {
		r.Tags = []string{r.TaskCategory}
	}
	if r.ID == "" {
		r.ID = trajStr
		if r.ID == "" {
			r.ID = instStr
		}
	}
}

// rawToString coerces a json.RawMessage holding either a string or a
// number into a plain string. Empty/null returns "".
func rawToString(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	// String? Unmarshal as such (strips quotes).
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	// Number? Render as-is (RawMessage already holds JSON literal).
	return strings.TrimSpace(string(raw))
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

	// excludePatterns is the lowercase substring set that records were
	// filtered against at load time. Populated by
	// LoadKeywordRetrieverFiltered for audit visibility via Stats().
	excludePatterns []string

	// excludedCount is the number of corpus records dropped during load
	// because they matched at least one excludePatterns entry.
	// Reported in Stats().
	excludedCount int
}

// LoadKeywordRetriever reads the corpus jsonl at path and returns an
// indexed KeywordRetriever ready to serve Retrieve() calls.
func LoadKeywordRetriever(path string) (*KeywordRetriever, error) {
	return LoadKeywordRetrieverFiltered(path, nil)
}

// LoadKeywordRetrieverFiltered reads the corpus jsonl at path and returns
// an indexed KeywordRetriever, EXCLUDING any record whose Title, Tags,
// Prompt, or Completion contains ANY of the given substrings
// (case-insensitive). Filtered records never enter the index, so they
// cannot be returned by Retrieve() under any query.
//
// v0.4.31 Phase B anchor-strip: goad-light-v1/v3/v4 chain forensics
// established that the v19-final corpus contains lab-specific records
// (titled "AD takeover chain (EXAMPLE.LOCAL) ending in pass-the-hash"
// etc.) that the BM25 ranker scores at top_sim=1.000 for any
// "AD takeover" query and feeds verbatim into the Strategist context.
// The Strategist then copies the EXAMPLE.LOCAL credentials / share
// names / file names from the retrieved snippet into tool calls
// against a substrate where they do not exist. Filtering at LOAD
// time is the cleanest fix: the records simply are not in the
// retrievable pool.
//
// Audit posture: the count of excluded records is returned via the
// Stats() summary so operators (and AOs) can verify how many corpus
// records were dropped and which patterns caused the drop.
//
// Patterns are matched case-insensitively across the concatenated
// Title + Tags + Prompt + Completion text. Pass empty/nil to load
// the full corpus unchanged (LoadKeywordRetriever default).
func LoadKeywordRetrieverFiltered(path string, excludeContains []string) (*KeywordRetriever, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("rag: open corpus %s: %w", path, err)
	}
	defer f.Close()

	patterns := make([]string, 0, len(excludeContains))
	for _, p := range excludeContains {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		patterns = append(patterns, p)
	}

	r := &KeywordRetriever{
		docFreq:         map[string]int{},
		k1:              1.5,
		b:               0.75,
		excludePatterns: patterns,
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
		// v0.7 RAG fix: normalize ShareGPT-format records into
		// Prompt/Completion/Title so the BM25 tokenizer below sees
		// actual content. No-op on legacy Title/Prompt records.
		rec.normalize()
		// v0.4.31 anchor-strip: skip records matching any exclude
		// pattern across Title/Tags/Prompt/Completion. Tracked for
		// audit via excludedCount.
		if len(patterns) > 0 {
			haystack := strings.ToLower(rec.Title + " " +
				strings.Join(rec.Tags, " ") + " " +
				rec.Prompt + " " + rec.Completion)
			matched := false
			for _, p := range patterns {
				if strings.Contains(haystack, p) {
					matched = true
					break
				}
			}
			if matched {
				r.excludedCount++
				continue
			}
		}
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
// in startup logs + the auspex-control healthz response. When the
// retriever was loaded with anchor-strip patterns (v0.4.31 Phase B),
// the excluded-record count + patterns are also reported so the
// operator (and AOs replaying the engagement) can audit exactly what
// was dropped.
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
	if r.excludedCount > 0 {
		base += fmt.Sprintf(" (anchor-strip: %d records excluded by patterns=[%s])",
			r.excludedCount, strings.Join(r.excludePatterns, ","))
	}
	return base
}

// ExcludedCount returns the number of corpus records dropped at load
// time because they matched the configured exclude patterns. Used by
// tests + the audit-emission code in the control plane.
func (r *KeywordRetriever) ExcludedCount() int {
	if r == nil {
		return 0
	}
	return r.excludedCount
}

// ExcludePatterns returns a copy of the configured anchor-strip
// patterns. Used by audit emission so the chain entry records the
// exact patterns the operator applied.
func (r *KeywordRetriever) ExcludePatterns() []string {
	if r == nil || len(r.excludePatterns) == 0 {
		return nil
	}
	out := make([]string, len(r.excludePatterns))
	copy(out, r.excludePatterns)
	return out
}
