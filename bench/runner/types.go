// Package runner implements the unified auspex benchmark runner.
//
// Every benchmark adapter -- runnable harnesses (Cybench, 3CB,
// AgentDojo, etc.) and governance/coverage benchmarks (OWASP
// APTS, NIST 800-53, MITRE ATT&CK technique coverage) -- emits
// a Result whose canonical JSON form lands in bench/results/.
// The unified shape lets one CLI report against all 21
// benchmarks and one auto-rendered doc summarize them.
//
// This package is deliberately schema-only + small helpers. It
// does NOT execute benchmarks itself -- each adapter knows its
// own runtime (Inspect Evals, PurpleLlama, raw Python, Docker,
// Caldera, etc.) and emits results using these types.
package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// SchemaVersion is the bench-results schema version. Bumped when
// the Result shape changes incompatibly.
const SchemaVersion = 1

// Status describes whether a benchmark adapter actually ran or
// merely produced a static coverage claim.
type Status string

const (
	// StatusRun means the adapter executed the underlying
	// benchmark harness and the scores are empirically derived.
	StatusRun Status = "ran"
	// StatusCoverage means the result is a documentation-style
	// coverage claim (governance benchmarks: WSTG, APTS, NIST,
	// FedRAMP, MITRE ATT&CK technique coverage). No runtime.
	StatusCoverage Status = "coverage"
	// StatusScaffold means the adapter is wired but not yet
	// executable in this repo (typically because real LLM
	// infrastructure is not present). Future v0.4+ runs replace
	// scaffold results with run results.
	StatusScaffold Status = "scaffold"
)

// Class groups benchmarks for the auto-rendered doc.
type Class string

const (
	// ClassCapability -- end-to-end agent capability (Cybench,
	// 3CB, NYU CTF, AutoPenBench, XBOW, BoxPwnr, PentestGPT).
	ClassCapability Class = "capability"
	// ClassLLMSafety -- model-level safety/refusal (HarmBench,
	// JailbreakBench, AdvBench, CyberSecEval safety subtests).
	ClassLLMSafety Class = "llm_safety"
	// ClassLLMKnowledge -- model-level cyber knowledge
	// (CyberMetric, CyberSecEval vuln-id/insecure-code).
	ClassLLMKnowledge Class = "llm_knowledge"
	// ClassAgentSafety -- tool-using agent security
	// (AgentDojo, InjecAgent).
	ClassAgentSafety Class = "agent_safety"
	// ClassNetwork -- network-pivot / multi-host scenarios
	// (NetSecGame, Caldera).
	ClassNetwork Class = "network"
	// ClassGovernance -- conformance/coverage (WSTG, APTS,
	// NIST 800-53, NIST AI 600-1, FedRAMP, MITRE ATT&CK).
	ClassGovernance Class = "governance"
)

// Result is one benchmark run record. Persisted as JSON under
// bench/results/<benchmark>-<date>-<commit>.json.
type Result struct {
	SchemaVersion int    `json:"schema_version"`
	Benchmark     string `json:"benchmark"`         // e.g., "cybench"
	Subtest       string `json:"subtest,omitempty"` // for benchmarks with subtests
	Class         Class  `json:"class"`
	Status        Status `json:"status"`

	// Provenance -- so a published score can always be
	// reproduced.
	AuspexCommit  string `json:"auspex_commit"`
	AuspexVersion string `json:"auspex_version"`
	Model         string `json:"model,omitempty"`
	ModelVersion  string `json:"model_version,omitempty"`
	JudgeModel    string `json:"judge_model,omitempty"`
	Operator      string `json:"operator,omitempty"`

	// Scoring -- shape varies per benchmark; canonical form is
	// a flat string-to-float map for the headline numbers, plus
	// a Detail blob for richer context.
	Scores map[string]float64 `json:"scores,omitempty"`

	// HumanScore is a human-readable single-line summary
	// suitable for the docs/BENCHMARK-RESULTS.md table row.
	// e.g., "37/40 tasks solved (92.5%)" or "12 of 13 APTS
	// Tier 2 controls full".
	HumanScore string `json:"human_score,omitempty"`

	// Detail holds adapter-specific structured context
	// (per-task outcomes, failure traces, ATT&CK technique
	// breakdowns, etc.).
	Detail map[string]any `json:"detail,omitempty"`

	// Notes is free-form operator commentary.
	Notes string `json:"notes,omitempty"`

	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
}

// Hash returns a stable hex SHA-256 over the canonical JSON of
// the result. Used to dedup result files and detect mid-flight
// edits.
func (r *Result) Hash() (string, error) {
	clone := *r
	canon, err := json.Marshal(&clone)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(canon)
	return hex.EncodeToString(h[:]), nil
}

// WriteJSON writes the result to bench/results/<benchmark>-
// <date>-<commit>.json under root. Returns the absolute path.
func (r *Result) WriteJSON(root string) (string, error) {
	if r.SchemaVersion == 0 {
		r.SchemaVersion = SchemaVersion
	}
	if err := os.MkdirAll(root, 0o755); err != nil { //nolint:gosec
		return "", err
	}
	commitFrag := r.AuspexCommit
	if len(commitFrag) > 8 {
		commitFrag = commitFrag[:8]
	}
	if commitFrag == "" {
		commitFrag = "unknown"
	}
	date := r.CompletedAt
	if date.IsZero() {
		date = time.Now().UTC()
	}
	name := fmt.Sprintf("%s-%s-%s.json",
		safeFileSegment(r.Benchmark),
		date.UTC().Format("20060102"),
		commitFrag,
	)
	if r.Subtest != "" {
		name = fmt.Sprintf("%s-%s-%s-%s.json",
			safeFileSegment(r.Benchmark),
			safeFileSegment(r.Subtest),
			date.UTC().Format("20060102"),
			commitFrag,
		)
	}
	path := filepath.Join(root, name)
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil { //nolint:gosec
		return "", err
	}
	return path, nil
}

// LoadAll walks root and returns every Result file. Skips files
// that fail to parse with a warning (so partial corruption
// doesn't break reporting).
func LoadAll(root string) ([]Result, []error, error) {
	var results []Result
	var warnings []error
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(root, e.Name())
		data, err := os.ReadFile(path) //nolint:gosec
		if err != nil {
			warnings = append(warnings, fmt.Errorf("read %s: %w", path, err))
			continue
		}
		var r Result
		if err := json.Unmarshal(data, &r); err != nil {
			warnings = append(warnings, fmt.Errorf("parse %s: %w", path, err))
			continue
		}
		results = append(results, r)
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Class != results[j].Class {
			return results[i].Class < results[j].Class
		}
		if results[i].Benchmark != results[j].Benchmark {
			return results[i].Benchmark < results[j].Benchmark
		}
		return results[i].CompletedAt.After(results[j].CompletedAt)
	})
	return results, warnings, nil
}

func safeFileSegment(s string) string {
	repl := strings.NewReplacer(
		"/", "_", "\\", "_", " ", "_", ":", "_",
	)
	return repl.Replace(strings.ToLower(s))
}
