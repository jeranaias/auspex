package report

import (
	"strings"
	"testing"
	"time"
)

// v0.6 Phase 2: hero flag-capture spotlight + RFC 3161 TSA visibility
// + federally-fit compliance footer. The CISO demo asset.

func TestRenderHTML_HeroFlagSpotlight(t *testing.T) {
	r := &Report{
		SchemaVersion: 1,
		GeneratedAt:   time.Now(),
		Engagement:    EngagementSummary{ID: "eng-hero-test"},
		CapturedFlags: []CapturedFlag{
			{
				Value:    "HTB{ausp3x_0wn3d_via_kerb3r04st_2026}",
				Asset:    "10.20.0.10",
				Tool:     "shell_exec",
				StepID:   "step_22",
				Captured: time.Date(2026, 5, 17, 21, 0, 0, 0, time.UTC),
			},
		},
	}
	out, err := RenderHTML(r)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "FLAG CAPTURED") {
		t.Error("expected FLAG CAPTURED hero header")
	}
	if !strings.Contains(s, "HTB{ausp3x_0wn3d_via_kerb3r04st_2026}") {
		t.Error("expected flag value in hero")
	}
	if !strings.Contains(s, "hero-flag") {
		t.Error("expected hero-flag CSS class")
	}
	if !strings.Contains(s, "RFC 3161 TSA stamp") {
		t.Error("expected RFC 3161 framing in hero note")
	}
}

func TestRenderHTML_HeroFlagPlural(t *testing.T) {
	r := &Report{
		SchemaVersion: 1,
		Engagement:    EngagementSummary{ID: "eng-multi"},
		CapturedFlags: []CapturedFlag{
			{Value: "HTB{flag1}"},
			{Value: "HTB{flag2}"},
		},
	}
	out, _ := RenderHTML(r)
	s := string(out)
	if !strings.Contains(s, "FLAGS CAPTURED") {
		t.Errorf("expected pluralized FLAGS CAPTURED for 2 flags, got: %s",
			s[strings.Index(s, "FLAG"):min(strings.Index(s, "FLAG")+40, len(s))])
	}
}

func TestRenderHTML_NoHeroWhenNoFlags(t *testing.T) {
	r := &Report{
		SchemaVersion: 1,
		Engagement:    EngagementSummary{ID: "eng-empty"},
	}
	out, _ := RenderHTML(r)
	s := string(out)
	if strings.Contains(s, "FLAG CAPTURED") || strings.Contains(s, "FLAGS CAPTURED") {
		t.Error("expected no hero block when CapturedFlags is empty")
	}
	// hero-flag-title only appears inside the rendered <h2 class="hero-flag-title">
	// (CSS uses .hero-flag-title which never matches strings.Contains on
	// the dot-prefixed selector). Check for the actual HTML element use:
	if strings.Contains(s, `<h2 class="hero-flag-title">`) {
		t.Error("expected no hero-flag-title element when no flags")
	}
}

func TestRenderHTML_TSAAnchorVisibility(t *testing.T) {
	r := &Report{
		SchemaVersion: 1,
		Engagement:    EngagementSummary{ID: "eng-tsa"},
		AuditChain: AuditChainSummary{
			Path:           "/data/chain.jsonl",
			EntryCount:     143,
			Verified:       true,
			TSAAnchorCount: 12,
			LatestTSAStamp: time.Date(2026, 5, 17, 21, 5, 0, 0, time.UTC),
			TSAIssuer:      "rfc3161:https://freetsa.org/tsr",
		},
	}
	out, _ := RenderHTML(r)
	s := string(out)
	if !strings.Contains(s, "RFC 3161 anchors") {
		t.Error("expected RFC 3161 anchor count surfaced")
	}
	if !strings.Contains(s, "12 stamps") {
		t.Error("expected pluralized 12 stamps")
	}
	if !strings.Contains(s, "rfc3161:https://freetsa.org/tsr") {
		t.Errorf("expected TSA issuer surfaced, got: %s",
			s[max(0, strings.Index(s, "RFC 3161")):min(strings.Index(s, "RFC 3161")+500, len(s))])
	}
	if !strings.Contains(s, "2026-05-17T21:05:00Z") {
		t.Error("expected latest TSA stamp time")
	}
}

func TestRenderHTML_NoTSASection_WhenZeroAnchors(t *testing.T) {
	r := &Report{
		SchemaVersion: 1,
		Engagement:    EngagementSummary{ID: "eng-no-tsa"},
		AuditChain: AuditChainSummary{
			Path:           "/data/chain.jsonl",
			EntryCount:     143,
			Verified:       true,
			TSAAnchorCount: 0,
		},
	}
	out, _ := RenderHTML(r)
	s := string(out)
	if strings.Contains(s, "RFC 3161 anchors") {
		t.Error("expected NO RFC 3161 section when TSAAnchorCount == 0")
	}
}

func TestRenderHTML_ComplianceFooter(t *testing.T) {
	r := &Report{
		SchemaVersion: 1,
		Engagement:    EngagementSummary{ID: "eng-compliance"},
	}
	out, _ := RenderHTML(r)
	s := string(out)
	// Every framework auspex maps against must be in the footer.
	wants := []string{
		"NIST AI RMF",
		"GOV-1.7",
		"MEAS-2.5",
		"MEAS-2.6",
		"NIST AI 600-1",
		"GAO-21-519SP",
		"OWASP Top 10 for LLM",
		"LLM06 Excessive Agency",
		"EO 14028",
		"CycloneDX SBOM",
		"FRE 902(13)",
		"federally-fit autonomous offensive cyber",
		"Apache 2.0",
		"abliterated Gemma 4 31B",
		"github.com/thornveil-ai/auspex",
	}
	for _, want := range wants {
		if !strings.Contains(s, want) {
			t.Errorf("compliance footer missing: %q", want)
		}
	}
}

func TestRenderHTML_SelfContained_NoExternalAssets(t *testing.T) {
	// The HTML must be self-contained (no external CSS/JS URLs) so it
	// can be emailed/attached cleanly to federal AOs without breaking
	// air-gap policies.
	r := &Report{
		SchemaVersion: 1,
		Engagement:    EngagementSummary{ID: "eng-self-contained"},
		CapturedFlags: []CapturedFlag{{Value: "HTB{x}"}},
		AuditChain:    AuditChainSummary{TSAAnchorCount: 5},
	}
	out, _ := RenderHTML(r)
	s := string(out)
	bad := []string{
		`href="http`, `href='http`,
		`src="http`, `src='http`,
		`@import`, `import url(`,
	}
	for _, b := range bad {
		if strings.Contains(s, b) {
			t.Errorf("HTML not self-contained: found %q (external asset reference)", b)
		}
	}
}

// Helpers for older Go versions (Go 1.20 doesn't have min/max for ints).
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
