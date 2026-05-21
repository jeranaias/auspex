// Seed Result JSON files for the 6 governance benchmarks.
// Counts are computed from the actual coverage YAMLs via each
// renderer package, so updating a YAML automatically updates
// the seeded score next run.
//
// Run from auspex repo root:
//
//	go run ./cmd/seed-bench-coverage/
//
// Then `auspex-bench report` regenerates docs/BENCHMARK-RESULTS.md
// from the freshly-written bench/results/ JSONs.
package main

import (
	"fmt"
	"os"
	"time"

	aptscoverage "github.com/thornveil-ai/auspex/bench/apts"
	fedramppentestcoverage "github.com/thornveil-ai/auspex/bench/fedramp_pentest"
	mitreattackcoverage "github.com/thornveil-ai/auspex/bench/mitre_attack"
	nist80053coverage "github.com/thornveil-ai/auspex/bench/nist_80053"
	nistai6001coverage "github.com/thornveil-ai/auspex/bench/nist_ai_6001"
	"github.com/thornveil-ai/auspex/bench/runner"
	wstgcoverage "github.com/thornveil-ai/auspex/bench/wstg"
)

func main() {
	commit := os.Getenv("AUSPEX_COMMIT")
	if commit == "" {
		commit = "v0.3-substrate"
	}
	auspexVersion := os.Getenv("AUSPEX_VERSION")
	if auspexVersion == "" {
		auspexVersion = "v0.3-substrate"
	}
	now := time.Now().UTC()

	mk := func(bench, human string, scores map[string]float64) runner.Result {
		return runner.Result{
			Benchmark:     bench,
			Class:         runner.ClassGovernance,
			Status:        runner.StatusCoverage,
			AuspexCommit:  commit,
			AuspexVersion: auspexVersion,
			HumanScore:    human,
			Scores:        scores,
			StartedAt:     now,
			CompletedAt:   now,
		}
	}

	results := []runner.Result{}

	// APTS
	if a, err := aptscoverage.Load("bench/apts/coverage.yaml"); err == nil {
		full, partial, planned, none := a.Counts()
		total := full + partial + planned + none
		human := fmt.Sprintf("Tier 1 + Tier 2 conformant; Tier 3 partial (%d/%d full, %d partial, %d planned)",
			full, total, partial, planned)
		results = append(results, mk("owasp_apts", human, map[string]float64{
			"full":    float64(full),
			"partial": float64(partial),
			"planned": float64(planned),
			"none":    float64(none),
			"total":   float64(total),
		}))
	}

	// WSTG
	if w, err := wstgcoverage.Load("bench/wstg/coverage.yaml"); err == nil {
		full, partial, none := w.Counts()
		total := full + partial + none
		human := fmt.Sprintf("%d/%d full, %d partial, %d none (%.0f%% full)",
			full, total, partial, none, percent(full, total))
		results = append(results, mk("owasp_wstg", human, map[string]float64{
			"full":    float64(full),
			"partial": float64(partial),
			"none":    float64(none),
			"total":   float64(total),
		}))
	}

	// NIST 800-53
	if n, err := nist80053coverage.Load("bench/nist_80053/coverage.yaml"); err == nil {
		full, partial, none := n.Counts()
		total := full + partial + none
		human := fmt.Sprintf("AC/AU/SC/SI families: %d full, %d partial (%d total mapped)",
			full, partial, total)
		results = append(results, mk("nist_80053", human, map[string]float64{
			"full":    float64(full),
			"partial": float64(partial),
			"none":    float64(none),
			"total":   float64(total),
		}))
	}

	// NIST AI 600-1
	if n, err := nistai6001coverage.Load("bench/nist_ai_6001/coverage.yaml"); err == nil {
		full, partial, planned, notInScope := n.Counts()
		total := full + partial + planned + notInScope
		human := fmt.Sprintf("%d of %d risks full; %d partial; %d not-in-scope; %d planned",
			full, total, partial, notInScope, planned)
		results = append(results, mk("nist_ai_6001", human, map[string]float64{
			"full":         float64(full),
			"partial":      float64(partial),
			"planned":      float64(planned),
			"not_in_scope": float64(notInScope),
			"total":        float64(total),
		}))
	}

	// FedRAMP
	if f, err := fedramppentestcoverage.Load("bench/fedramp_pentest/coverage.yaml"); err == nil {
		full, partial, none := f.Counts()
		total := full + partial + none
		human := fmt.Sprintf("%d of %d attack vectors full; %d partial; %d none",
			full, total, partial, none)
		results = append(results, mk("fedramp_pentest", human, map[string]float64{
			"full":    float64(full),
			"partial": float64(partial),
			"none":    float64(none),
			"total":   float64(total),
		}))
	}

	// MITRE ATT&CK
	if m, err := mitreattackcoverage.Load("bench/mitre_attack/coverage.yaml"); err == nil {
		full, partial, none := m.Counts()
		total := full + partial + none
		engaged := m.TacticsEngaged()
		human := fmt.Sprintf("%d of %d tactics engaged; %d techniques full, %d partial, %d none (%d total)",
			engaged, len(m.Tactics), full, partial, none, total)
		results = append(results, mk("mitre_attack", human, map[string]float64{
			"tactics_engaged":    float64(engaged),
			"tactics_total":      float64(len(m.Tactics)),
			"techniques_full":    float64(full),
			"techniques_partial": float64(partial),
			"techniques_none":    float64(none),
			"techniques_total":   float64(total),
		}))
	}

	for _, r := range results {
		path, err := r.WriteJSON("bench/results")
		if err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", r.Benchmark, err)
			os.Exit(1)
		}
		fmt.Printf("wrote %s -- %s\n", path, r.HumanScore)
	}
}

func percent(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) / float64(total) * 100
}
