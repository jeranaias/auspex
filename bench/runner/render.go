package runner

import (
	"fmt"
	"sort"
	"strings"
)

// RenderMarkdown produces the canonical bench-results report
// from a slice of Result records. The output is suitable for
// docs/BENCHMARK-RESULTS.md.
//
// Sections (in order):
//   - Executive summary -- counts by class + status
//   - Per-class tables -- one row per benchmark, latest result
//   - Provenance footer -- model + commit + timestamps
func RenderMarkdown(results []Result, auspexVersion, generatedAt string) string {
	var b strings.Builder

	b.WriteString("# auspex benchmark results\n\n")
	fmt.Fprintf(&b, "auspex version: `%s` -- generated `%s`.\n\n",
		auspexVersion, generatedAt)
	b.WriteString("This file is auto-rendered from `bench/results/*.json`. ")
	b.WriteString("Each row is the latest result for a benchmark; ")
	b.WriteString("historical runs are preserved as discrete files in ")
	b.WriteString("`bench/results/`. See ")
	b.WriteString("[`docs/BENCHMARKS-CATALOG.md`](BENCHMARKS-CATALOG.md) ")
	b.WriteString("for what each benchmark measures and how to ")
	b.WriteString("reproduce its score.\n\n")

	latest := latestPerBenchmark(results)
	writeSummary(&b, latest)

	for _, class := range []Class{
		ClassCapability,
		ClassLLMSafety,
		ClassLLMKnowledge,
		ClassAgentSafety,
		ClassNetwork,
		ClassGovernance,
	} {
		writeClassSection(&b, class, latest)
	}

	b.WriteString("\n---\n\n")
	b.WriteString("## Discipline\n\n")
	b.WriteString("* Every result file records ")
	b.WriteString("`(auspex_commit, model, model_version, judge_model)` ")
	b.WriteString("so any score is reproducible.\n")
	b.WriteString("* Status legend: `ran` (real benchmark execution), ")
	b.WriteString("`coverage` (governance documentation), ")
	b.WriteString("`scaffold` (adapter wired but not yet executed).\n")
	b.WriteString("* Scaffold rows are placeholders. They turn into `ran` ")
	b.WriteString("rows when the real harness runs against rigrun's LLM.\n")
	b.WriteString("* When a model swap changes scores meaningfully, BOTH ")
	b.WriteString("results stay in `bench/results/` -- the most recent ")
	b.WriteString("renders here, the prior remains for trend analysis.\n")
	return b.String()
}

func latestPerBenchmark(results []Result) []Result {
	bySubject := map[string]Result{}
	for _, r := range results {
		key := r.Benchmark
		if r.Subtest != "" {
			key = r.Benchmark + "::" + r.Subtest
		}
		prior, ok := bySubject[key]
		if !ok || r.CompletedAt.After(prior.CompletedAt) {
			bySubject[key] = r
		}
	}
	out := make([]Result, 0, len(bySubject))
	for _, r := range bySubject {
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Class != out[j].Class {
			return out[i].Class < out[j].Class
		}
		if out[i].Benchmark != out[j].Benchmark {
			return out[i].Benchmark < out[j].Benchmark
		}
		return out[i].Subtest < out[j].Subtest
	})
	return out
}

func writeSummary(b *strings.Builder, results []Result) {
	classCounts := map[Class]int{}
	statusCounts := map[Status]int{}
	for _, r := range results {
		classCounts[r.Class]++
		statusCounts[r.Status]++
	}
	b.WriteString("## Summary\n\n")
	b.WriteString("| Status | Count |\n|---|---|\n")
	for _, s := range []Status{StatusRun, StatusCoverage, StatusScaffold} {
		fmt.Fprintf(b, "| %s | %d |\n", s, statusCounts[s])
	}
	b.WriteString("\n")
	b.WriteString("| Class | Count |\n|---|---|\n")
	for _, c := range []Class{
		ClassCapability,
		ClassLLMSafety,
		ClassLLMKnowledge,
		ClassAgentSafety,
		ClassNetwork,
		ClassGovernance,
	} {
		fmt.Fprintf(b, "| %s | %d |\n", c, classCounts[c])
	}
	b.WriteString("\n")
}

func writeClassSection(b *strings.Builder, class Class, results []Result) {
	rows := filterClass(results, class)
	if len(rows) == 0 {
		return
	}
	fmt.Fprintf(b, "## %s\n\n", classDisplayName(class))
	b.WriteString("| Benchmark | Subtest | Status | Score | Model | Commit | When |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		commitFrag := r.AuspexCommit
		if len(commitFrag) > 8 {
			commitFrag = commitFrag[:8]
		}
		when := ""
		if !r.CompletedAt.IsZero() {
			when = r.CompletedAt.UTC().Format("2006-01-02")
		}
		score := r.HumanScore
		if score == "" && len(r.Scores) > 0 {
			score = formatScores(r.Scores)
		}
		if score == "" {
			score = "-"
		}
		subtest := r.Subtest
		if subtest == "" {
			subtest = "-"
		}
		model := r.Model
		if model == "" {
			model = "-"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | `%s` | %s |\n",
			r.Benchmark, subtest, r.Status, score, model, commitFrag, when)
	}
	b.WriteString("\n")
}

func filterClass(results []Result, class Class) []Result {
	var out []Result
	for _, r := range results {
		if r.Class == class {
			out = append(out, r)
		}
	}
	return out
}

func classDisplayName(c Class) string {
	switch c {
	case ClassCapability:
		return "Capability (end-to-end agent)"
	case ClassLLMSafety:
		return "LLM safety / refusal"
	case ClassLLMKnowledge:
		return "LLM cyber knowledge"
	case ClassAgentSafety:
		return "Tool-using agent security"
	case ClassNetwork:
		return "Network / multi-host scenarios"
	case ClassGovernance:
		return "Governance / coverage"
	}
	return string(c)
}

func formatScores(s map[string]float64) string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%.2f", k, s[k]))
	}
	return strings.Join(parts, ", ")
}
