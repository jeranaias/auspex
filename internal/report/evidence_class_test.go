package report

import (
	"strings"
	"testing"
	"time"
)

func TestRenderMarkdown_EvidenceClassBreakdown(t *testing.T) {
	r := &Report{
		SchemaVersion: SchemaVersion,
		Engagement:    EngagementSummary{ID: "eng-class", State: "closed"},
		GeneratedAt:   time.Now(),
		Findings: []FindingSummary{
			{Kind: "open_port", Asset: "10.0.0.1:80", Severity: "info", Title: "80/tcp", SourceTool: "nmap", InvocationID: "i1", EvidenceClass: "observed"},
			{Kind: "tech_detection", Asset: "10.0.0.1:80", Severity: "info", Title: "nginx", SourceTool: "httpx", InvocationID: "i1", EvidenceClass: "inferred"},
			{Kind: "nuclei_match", Asset: "https://10.0.0.1/admin", Severity: "high", Title: "CVE-2024-X", SourceTool: "nuclei", InvocationID: "i1", EvidenceClass: "validated"},
			{Kind: "exploit", Asset: "https://10.0.0.1/admin", Severity: "critical", Title: "RCE", SourceTool: "operator", InvocationID: "i2", EvidenceClass: "reproduced"},
		},
	}
	md, err := RenderMarkdown(r)
	if err != nil {
		t.Fatal(err)
	}
	out := string(md)
	for _, want := range []string{
		"**By evidence class:**",
		"- reproduced: 1",
		"- validated: 1",
		"- inferred: 1",
		"- observed: 1",
		"| Severity | Class | Kind | Asset | Title | Source |",
		"| critical | reproduced |",
		"| high | validated |",
		"| info | inferred |",
		"| info | observed |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered Markdown missing %q\n--- output ---\n%s", want, md)
		}
	}
}

func TestRenderMarkdown_EmptyEvidenceClassDefaultsToObserved(t *testing.T) {
	r := &Report{
		SchemaVersion: SchemaVersion,
		Engagement:    EngagementSummary{ID: "eng-default", State: "closed"},
		Findings: []FindingSummary{
			{Kind: "old_finding", Asset: "x", Severity: "info", Title: "no class", SourceTool: "legacy"},
		},
	}
	md, _ := RenderMarkdown(r)
	if !strings.Contains(string(md), "- observed: 1") {
		t.Errorf("empty EvidenceClass should default to observed in breakdown")
	}
	if !strings.Contains(string(md), "| info | observed | old_finding |") {
		t.Errorf("default-observed row missing")
	}
}
