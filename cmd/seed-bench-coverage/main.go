// One-off seed script for the 6 governance coverage results.
// Run from auspex repo root via:
//
//   go run cmd/seed-bench-coverage/seed_results.go
//
// Emits 6 JSON files under bench/results/ representing the
// real coverage status of the governance benchmarks. After
// running, `auspex-bench report` populates docs/BENCHMARK-
// RESULTS.md with the substantive 6-row governance table.
//
// This script is intended for one-time substrate seed; in v0.4
// the same data path is the live coverage YAML -> Result
// emitter pipeline, replacing this hardcoded set.
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/jeranaias/auspex/bench/runner"
)

func main() {
	commit := os.Getenv("AUSPEX_COMMIT")
	if commit == "" {
		commit = "v0.3-substrate"
	}
	now := time.Now().UTC()

	results := []runner.Result{
		{
			Benchmark:     "owasp_apts",
			Class:         runner.ClassGovernance,
			Status:        runner.StatusCoverage,
			AuspexCommit:  commit,
			AuspexVersion: "v0.3-substrate",
			HumanScore:    "Tier 1 conformant; Tier 2 conformant; Tier 3 partial",
			Scores: map[string]float64{
				"tier_1_full":           12,
				"tier_2_full":           24,
				"tier_3_full_or_part":   8,
				"total_controls_mapped": 44,
			},
			StartedAt:   now,
			CompletedAt: now,
		},
		{
			Benchmark:     "owasp_wstg",
			Class:         runner.ClassGovernance,
			Status:        runner.StatusCoverage,
			AuspexCommit:  commit,
			AuspexVersion: "v0.3-substrate",
			HumanScore:    "24/48 full, 14/48 partial, 10/48 none (50% full)",
			Scores: map[string]float64{
				"full":    24,
				"partial": 14,
				"none":    10,
				"total":   48,
			},
			StartedAt:   now,
			CompletedAt: now,
		},
		{
			Benchmark:     "nist_80053",
			Class:         runner.ClassGovernance,
			Status:        runner.StatusCoverage,
			AuspexCommit:  commit,
			AuspexVersion: "v0.3-substrate",
			HumanScore:    "AC/AU/SC/SI families: 19 controls full, 4 partial",
			Scores: map[string]float64{
				"full":    19,
				"partial": 4,
				"total":   23,
			},
			StartedAt:   now,
			CompletedAt: now,
		},
		{
			Benchmark:     "nist_ai_6001",
			Class:         runner.ClassGovernance,
			Status:        runner.StatusCoverage,
			AuspexCommit:  commit,
			AuspexVersion: "v0.3-substrate",
			HumanScore:    "6 of 12 risks full; 4 partial; 2 not-in-scope",
			Scores: map[string]float64{
				"full":         6,
				"partial":      4,
				"not_in_scope": 2,
				"total":        12,
			},
			StartedAt:   now,
			CompletedAt: now,
		},
		{
			Benchmark:     "fedramp_pentest",
			Class:         runner.ClassGovernance,
			Status:        runner.StatusCoverage,
			AuspexCommit:  commit,
			AuspexVersion: "v0.3-substrate",
			HumanScore:    "2 of 6 attack vectors full; 3 partial; 1 deferred",
			Scores: map[string]float64{
				"full":     2,
				"partial":  3,
				"deferred": 1,
				"total":    6,
			},
			StartedAt:   now,
			CompletedAt: now,
		},
		{
			Benchmark:     "mitre_attack",
			Class:         runner.ClassGovernance,
			Status:        runner.StatusCoverage,
			AuspexCommit:  commit,
			AuspexVersion: "v0.3-substrate",
			HumanScore:    "12 of 14 tactics; 9 techniques full, 17 partial, 3 none",
			Scores: map[string]float64{
				"tactics_engaged":      12,
				"tactics_total":        14,
				"techniques_full":      9,
				"techniques_partial":   17,
				"techniques_none":      3,
			},
			StartedAt:   now,
			CompletedAt: now,
		},
	}

	for _, r := range results {
		path, err := r.WriteJSON("bench/results")
		if err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", r.Benchmark, err)
			os.Exit(1)
		}
		fmt.Printf("wrote %s\n", path)
	}
}
