// Command auspex-corpus walks per-engagement audit chains and emits
// training-data jsonl in the same format corpus-prep.py produces for
// public CTF write-ups. This is Phase 5 of the god-tier capability
// stack: the closed-loop variant where auspex's own engagement
// outcomes become training material for the next-iteration model.
//
// Federal-fit story:
//   "every authorized engagement makes the next one better. The
//   training data is the audit chain -- cryptographically signed,
//   replay-verifiable, AO-approvable provenance."
//
// Status: SCAFFOLD. Walks chains, extracts (initial findings ->
// strategist plan -> tool outcomes -> next plan) sequences, emits
// jsonl. Operator-side labeling (success / partial / failure) is
// applied via a separate CLI flag against the resulting jsonl.
// Production conversion + label workflow is Phase 5 Days 1-3 work.
//
// Usage:
//   auspex-corpus convert \
//       --chains /data/rigrun/auspex/chains/ \
//       --engagement eng-2026-0511-ad-range \
//       --out training/eng-2026-0511-ad-range.jsonl
//
//   auspex-corpus label \
//       --jsonl training/eng-2026-0511-ad-range.jsonl \
//       --outcome partial \
//       --signed-by user-praetor
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// TrainingExample is one (prompt, completion) row for the SFT
// pipeline. Mirrors the shape corpus-prep.py emits for public
// write-ups -- so engagement-derived training data and public
// write-up training data merge cleanly in the same training run.
type TrainingExample struct {
	ID           string   `json:"id"`
	SourceURL    string   `json:"source_url"` // auspex chain path for engagement-derived
	Author       string   `json:"author"`     // "auspex-engagement"
	License      string   `json:"license"`    // "auspex-engagement-internal"
	Tags         []string `json:"tags"`
	Difficulty   string   `json:"difficulty"` // graded by operator post-hoc
	Prompt       string   `json:"prompt"`
	Completion   string   `json:"completion"`
	Outcome      string   `json:"outcome"` // success | partial | failure | unlabeled
	EngagementID string   `json:"engagement_id"`
	ChainHash    string   `json:"chain_hash"` // hmac chain head, for replay verifiability
	SignedBy     string   `json:"signed_by"`  // operator who applied the outcome label
	SignedAt     string   `json:"signed_at"`
}

// chainEntry is a minimal subset of the audit-chain row schema we
// need for training-data extraction. Full schema lives in
// internal/audit -- importing it here would create cycles, so we
// re-declare the relevant fields locally.
type chainEntry struct {
	Sequence     int                    `json:"sequence"`
	Timestamp    string                 `json:"timestamp"`
	EngagementID string                 `json:"engagement_id"`
	Kind         string                 `json:"kind"`
	ThisHMAC     string                 `json:"this_hmac"`
	Detail       map[string]interface{} `json:"detail"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: auspex-corpus {convert|label} [opts]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "convert":
		runConvert(os.Args[2:])
	case "label":
		runLabel(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
}

func runConvert(argv []string) {
	fs := flag.NewFlagSet("convert", flag.ExitOnError)
	chainsDir := fs.String("chains", "", "auspex chains root (e.g. /data/rigrun/auspex/chains)")
	engagementID := fs.String("engagement", "", "engagement id to extract (empty = all)")
	out := fs.String("out", "", "output jsonl path (required)")
	if err := fs.Parse(argv); err != nil {
		os.Exit(2)
	}
	if *chainsDir == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "convert: --chains and --out are required")
		os.Exit(2)
	}

	outFile, err := os.Create(*out)
	if err != nil {
		log.Fatalf("create out: %v", err)
	}
	defer outFile.Close()

	enc := json.NewEncoder(outFile)
	count := 0

	walk := func(engID, chainPath string) {
		examples, err := extractFromChain(engID, chainPath)
		if err != nil {
			log.Printf("WARN: skip %s: %v", engID, err)
			return
		}
		for _, ex := range examples {
			if err := enc.Encode(ex); err != nil {
				log.Fatalf("encode: %v", err)
			}
			count++
		}
		log.Printf("converted %s -> %d examples", engID, len(examples))
	}

	if *engagementID != "" {
		chainPath := filepath.Join(*chainsDir, *engagementID, "chain.jsonl")
		walk(*engagementID, chainPath)
	} else {
		// Walk all subdirs.
		entries, err := os.ReadDir(*chainsDir)
		if err != nil {
			log.Fatalf("readdir: %v", err)
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			chainPath := filepath.Join(*chainsDir, e.Name(), "chain.jsonl")
			if _, err := os.Stat(chainPath); err == nil {
				walk(e.Name(), chainPath)
			}
		}
	}
	log.Printf("done: %d training examples in %s", count, *out)
}

func runLabel(argv []string) {
	fs := flag.NewFlagSet("label", flag.ExitOnError)
	in := fs.String("jsonl", "", "input jsonl (will be modified in place)")
	outcome := fs.String("outcome", "", "success | partial | failure")
	signedBy := fs.String("signed-by", "", "operator identifier applying the label")
	if err := fs.Parse(argv); err != nil {
		os.Exit(2)
	}
	if *in == "" || *outcome == "" || *signedBy == "" {
		fmt.Fprintln(os.Stderr, "label: --jsonl, --outcome, --signed-by required")
		os.Exit(2)
	}
	validOutcomes := map[string]bool{"success": true, "partial": true, "failure": true}
	if !validOutcomes[*outcome] {
		fmt.Fprintf(os.Stderr, "outcome must be one of: success, partial, failure\n")
		os.Exit(2)
	}

	src, err := os.ReadFile(*in)
	if err != nil {
		log.Fatalf("read: %v", err)
	}
	tmp := *in + ".tmp"
	dst, err := os.Create(tmp)
	if err != nil {
		log.Fatalf("create tmp: %v", err)
	}
	enc := json.NewEncoder(dst)
	for _, line := range strings.Split(string(src), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ex TrainingExample
		if err := json.Unmarshal([]byte(line), &ex); err != nil {
			log.Printf("WARN: skip line: %v", err)
			continue
		}
		ex.Outcome = *outcome
		ex.SignedBy = *signedBy
		ex.SignedAt = time.Now().UTC().Format(time.RFC3339)
		if err := enc.Encode(ex); err != nil {
			log.Fatalf("encode: %v", err)
		}
	}
	dst.Close()
	if err := os.Rename(tmp, *in); err != nil {
		log.Fatalf("rename: %v", err)
	}
	log.Printf("labeled all examples in %s as %s (signed by %s)", *in, *outcome, *signedBy)
}

// extractFromChain reads an audit chain and emits one
// TrainingExample per (plan_proposed, executed-steps, summary)
// triple. The Prompt is the engagement context + findings up to
// the plan; the Completion is the plan itself + tool outcomes.
//
// Production impl is Phase 5 Days 1-3 work -- this scaffold reads
// the chain, counts plan_proposed events, and emits one stub
// example per plan event with a placeholder Prompt/Completion. Full
// fidelity extraction (rebuilding the strategist user-prompt as it
// existed at plan time, capturing the resulting plan JSON, summarizing
// the tool outcomes) is the bulk of Phase 5 effort.
func extractFromChain(engagementID, chainPath string) ([]TrainingExample, error) {
	f, err := os.Open(chainPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	dec := json.NewDecoder(f)
	var out []TrainingExample
	planCount := 0
	var lastHMAC string
	for {
		var e chainEntry
		if err := dec.Decode(&e); err != nil {
			if err == io.EOF {
				break
			}
			return out, fmt.Errorf("decode: %w", err)
		}
		lastHMAC = e.ThisHMAC
		if e.Kind == "plan_proposed" {
			planCount++
			// Scaffold: emit a placeholder example. Production
			// impl will reconstruct the strategist user prompt
			// from prior chain context and serialize the plan
			// detail as the completion.
			out = append(out, TrainingExample{
				ID:           fmt.Sprintf("%s-plan-%d", engagementID, planCount),
				SourceURL:    fmt.Sprintf("auspex-chain://%s/plan-%d", engagementID, planCount),
				Author:       "auspex-engagement",
				License:      "auspex-engagement-internal",
				Tags:         []string{"auspex", "engagement", engagementID},
				Difficulty:   "unlabeled",
				Prompt:       fmt.Sprintf("(scaffold) prompt context for plan %d of %s", planCount, engagementID),
				Completion:   fmt.Sprintf("(scaffold) plan #%d JSON would be here", planCount),
				Outcome:      "unlabeled",
				EngagementID: engagementID,
				ChainHash:    lastHMAC,
				SignedBy:     "",
				SignedAt:     "",
			})
		}
	}
	return out, nil
}
