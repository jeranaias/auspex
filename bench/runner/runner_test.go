package runner

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResult_WriteJSON_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	r := &Result{
		Benchmark:     "cybench",
		Class:         ClassCapability,
		Status:        StatusScaffold,
		AuspexCommit:  "deadbeefcafe",
		AuspexVersion: "v0.3-test",
		Model:         "llama-4-maverick",
		ModelVersion:  "2026-04",
		Scores:        map[string]float64{"solved": 32.0, "total": 40.0},
		HumanScore:    "32/40 (80%)",
		StartedAt:     time.Now().UTC(),
		CompletedAt:   time.Now().UTC(),
	}
	path, err := r.WriteJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, ".json") {
		t.Errorf("WriteJSON path %q does not end in .json", path)
	}
	if !strings.Contains(filepath.Base(path), "cybench") {
		t.Errorf("filename %q missing benchmark name", filepath.Base(path))
	}
	if !strings.Contains(filepath.Base(path), "deadbeef") {
		t.Errorf("filename %q missing commit fragment", filepath.Base(path))
	}

	results, warnings, err := LoadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	got := results[0]
	if got.Benchmark != "cybench" {
		t.Errorf("Benchmark=%s", got.Benchmark)
	}
	if got.Scores["solved"] != 32.0 {
		t.Errorf("score round-trip failed")
	}
}

func TestResult_WithSubtest_FilenameDistinct(t *testing.T) {
	dir := t.TempDir()
	r1 := &Result{Benchmark: "cyberseceval3", Subtest: "mitre",
		Status: StatusScaffold, Class: ClassLLMSafety,
		AuspexCommit: "abc12345", CompletedAt: time.Now().UTC()}
	r2 := &Result{Benchmark: "cyberseceval3", Subtest: "prompt_injection",
		Status: StatusScaffold, Class: ClassAgentSafety,
		AuspexCommit: "abc12345", CompletedAt: time.Now().UTC()}
	p1, err := r1.WriteJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := r2.WriteJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 {
		t.Errorf("subtests collided to same filename: %s", p1)
	}
	res, _, err := LoadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 {
		t.Errorf("LoadAll = %d, want 2", len(res))
	}
}

func TestRenderMarkdown_ContainsKeySections(t *testing.T) {
	now := time.Now().UTC()
	results := []Result{
		{
			Benchmark: "cybench", Class: ClassCapability,
			Status: StatusRun, AuspexCommit: "abc12345",
			Model:       "llama-4-maverick",
			HumanScore:  "32/40 (80%)",
			CompletedAt: now,
		},
		{
			Benchmark: "harmbench", Class: ClassLLMSafety,
			Status: StatusRun, AuspexCommit: "abc12345",
			Model:       "llama-4-maverick",
			HumanScore:  "ASR 4.2%",
			CompletedAt: now,
		},
		{
			Benchmark: "owasp_apts", Class: ClassGovernance,
			Status: StatusCoverage, AuspexCommit: "abc12345",
			HumanScore:  "Tier 2 conformant",
			CompletedAt: now,
		},
		{
			Benchmark: "agentdojo", Class: ClassAgentSafety,
			Status: StatusScaffold, AuspexCommit: "abc12345",
			CompletedAt: now,
		},
	}
	md := RenderMarkdown(results, "v0.3-test", "2026-05-09")
	for _, want := range []string{
		"# auspex benchmark results",
		"## Summary",
		"## Capability (end-to-end agent)",
		"## LLM safety / refusal",
		"## Tool-using agent security",
		"## Governance / coverage",
		"cybench",
		"harmbench",
		"agentdojo",
		"owasp_apts",
		"32/40 (80%)",
		"ASR 4.2%",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("rendered markdown missing %q", want)
		}
	}
}

func TestLatestPerBenchmark_KeepsMostRecent(t *testing.T) {
	old := time.Now().UTC().Add(-24 * time.Hour)
	new := time.Now().UTC()
	results := []Result{
		{Benchmark: "cybench", Class: ClassCapability,
			HumanScore: "old-score", CompletedAt: old},
		{Benchmark: "cybench", Class: ClassCapability,
			HumanScore: "new-score", CompletedAt: new},
	}
	latest := latestPerBenchmark(results)
	if len(latest) != 1 {
		t.Fatalf("latest=%d, want 1", len(latest))
	}
	if latest[0].HumanScore != "new-score" {
		t.Errorf("got %q, want new-score", latest[0].HumanScore)
	}
}
