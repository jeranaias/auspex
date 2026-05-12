// Package rag implements Phase 3 of the god-tier capability stack:
// retrieval-augmented generation over a CTF write-ups corpus, so the
// Strategist can consult relevant past walkthroughs at plan time.
//
// Phase 2.5 (Layer 1 + Layer 2) gave the model service-level and
// engagement-level pentest reflexes via wrapper procedure hints and
// category-aware canonical chains. Phase 3 adds *historical
// precedent*: at each replan, retrieve top-K relevant write-up
// snippets based on the current findings, and inject them into the
// Strategist context as "similar past tasks solved this way."
//
// Architecture:
//
//   corpus/             curated write-ups in (challenge_description,
//                       solution_walkthrough) jsonl format
//   indexer/            embeds corpus entries with nomic-embed-text
//                       (US-origin, Apache 2.0) and stores as
//                       parquet + faiss / qdrant for nearest-neighbor
//                       lookup
//   retriever/          at runtime, embeds the current state
//                       (findings + category) and pulls top-K
//                       matches from the index
//   formatter/          renders retrieved snippets as Strategist-
//                       prompt-friendly bulleted hints
//
// Status: scaffold. The Retriever interface is defined; the
// production implementations against nomic-embed-text + a real
// corpus are Phase 3 Days 2-5 work (see god-tier roadmap).
//
// Federally-defensible properties:
//   * corpus license: Apache 2.0 + CC-BY only (CTFtime archives, HTB
//     public, picoCTF, OSCP-style walkthroughs)
//   * embedding model: nomic-embed-text (US-origin)
//   * provenance per retrieval: each snippet carries its source URL +
//     write-up author so AOs can audit what knowledge was injected
//   * retrievals are recorded in the audit chain as
//     "rag_snippet_retrieved" findings -- same auditability as any
//     other plan input
package rag

import (
	"context"
	"errors"
	"strings"

	"github.com/jeranaias/auspex/internal/wrapper"
)

// Snippet is one retrieved write-up entry surfaced to the Strategist.
type Snippet struct {
	// SourceURL is the canonical URL of the write-up (e.g.
	// https://ctftime.org/writeup/12345).
	SourceURL string

	// Author is the original author of the write-up. Surfacing
	// authorship is part of the federal provenance story.
	Author string

	// License is the corpus license tag ("apache-2.0", "cc-by", etc.)
	// used to gate which snippets can be injected into AO-reviewable
	// engagement chains.
	License string

	// Title is the short title (challenge name, etc.).
	Title string

	// Summary is the 200-500 char distilled solution sketch.
	Summary string

	// SimilarityScore is the cosine similarity to the query, 0..1.
	SimilarityScore float64

	// Tags is the corpus tag list (web, crypto, kerberoast, etc.).
	Tags []string
}

// RetrievalQuery is the input to a Retriever's Retrieve call.
type RetrievalQuery struct {
	// Category is the detected engagement category (Phase 2.5
	// Layer 2). Used as a coarse filter.
	Category string

	// Findings is the current set of accumulated findings. The
	// retriever produces an embedding from these and finds nearest
	// neighbors in the corpus.
	Findings []wrapper.Finding

	// MaxSnippets caps the number of returned snippets. Defaults
	// to 5 if zero.
	MaxSnippets int

	// LicenseAllowlist constrains which corpus licenses may be
	// returned. Empty means "any" (suitable for internal R&D);
	// production engagements typically constrain to apache-2.0 +
	// cc-by + cc0.
	LicenseAllowlist []string
}

// Retriever produces relevant write-up snippets given current
// findings + engagement category. The Strategist calls Retrieve
// before each replan and injects the results into the user prompt
// as "similar past tasks solved this way" context.
type Retriever interface {
	// Retrieve returns up to query.MaxSnippets snippets ranked by
	// similarity descending. Empty result is valid (no relevant
	// matches found) and is not an error.
	Retrieve(ctx context.Context, query RetrievalQuery) ([]Snippet, error)
}

// NoopRetriever is a no-op Retriever used in v0.4.x while the
// production corpus + index are not yet built. Returns empty result
// from every call.
type NoopRetriever struct{}

// Retrieve implements Retriever for the no-op case.
func (NoopRetriever) Retrieve(_ context.Context, _ RetrievalQuery) ([]Snippet, error) {
	return nil, nil
}

// StubRetriever is a deterministic in-memory Retriever used in
// tests + dev. Operators seed it with a fixed snippet list and
// optionally a per-category filter. Production retrievers (HTTP
// vector DB, local faiss index) implement the same interface.
type StubRetriever struct {
	Snippets []Snippet
}

// Retrieve returns the configured Snippets, filtered + capped.
func (s *StubRetriever) Retrieve(_ context.Context, q RetrievalQuery) ([]Snippet, error) {
	if s == nil {
		return nil, errors.New("rag: StubRetriever is nil")
	}
	cap := q.MaxSnippets
	if cap == 0 {
		cap = 5
	}
	allow := map[string]bool{}
	for _, l := range q.LicenseAllowlist {
		allow[strings.ToLower(l)] = true
	}
	var out []Snippet
	for _, sn := range s.Snippets {
		if len(allow) > 0 && !allow[strings.ToLower(sn.License)] {
			continue
		}
		out = append(out, sn)
		if len(out) >= cap {
			break
		}
	}
	return out, nil
}

// FormatForStrategist renders snippets as a bulleted block that the
// Strategist user-prompt builder can inject into context. Output is
// designed to be paste-safe inside the existing user-prompt
// structure -- no Markdown, plain text with leading indentation.
func FormatForStrategist(snips []Snippet) string {
	if len(snips) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n=== RELEVANT PAST WRITE-UPS (retrieved by similarity to current findings) ===\n")
	b.WriteString("These are SOLUTIONS to similar past CTF / pentest tasks. They are not\n")
	b.WriteString("breadcrumbs for THIS engagement -- they are precedent. Adapt the\n")
	b.WriteString("technique, do not blindly copy the specifics.\n\n")
	for i, s := range snips {
		b.WriteString(strings.Repeat("-", 60))
		b.WriteString("\n")
		if s.Title != "" {
			b.WriteString("title: ")
			b.WriteString(s.Title)
			b.WriteString("\n")
		}
		if s.Author != "" {
			b.WriteString("author: ")
			b.WriteString(s.Author)
			b.WriteString("\n")
		}
		if s.SourceURL != "" {
			b.WriteString("source: ")
			b.WriteString(s.SourceURL)
			b.WriteString("\n")
		}
		if len(s.Tags) > 0 {
			b.WriteString("tags: ")
			b.WriteString(strings.Join(s.Tags, ", "))
			b.WriteString("\n")
		}
		if s.Summary != "" {
			b.WriteString("summary:\n  ")
			b.WriteString(strings.ReplaceAll(s.Summary, "\n", "\n  "))
			b.WriteString("\n")
		}
		_ = i
	}
	b.WriteString(strings.Repeat("-", 60))
	b.WriteString("\n")
	return b.String()
}
