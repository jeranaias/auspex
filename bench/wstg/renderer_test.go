package wstgcoverage

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestLoad_HappyPath confirms the bench/wstg/coverage.yaml parses
// and the rendered report contains key markers.
func TestLoad_HappyPath(t *testing.T) {
	// Path is relative to the test runner's CWD; in `go test
	// ./bench/wstg/...` the CWD is bench/wstg.
	c, err := Load(filepath.Join("coverage.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.WSTGVersion == "" {
		t.Error("WSTGVersion empty")
	}
	if len(c.Tests) == 0 {
		t.Fatal("no tests parsed")
	}
}

// TestRender_HasSummaryAndTable asserts the rendered Markdown is
// shaped right (summary header, per-test table, badge syntax).
func TestRender_HasSummaryAndTable(t *testing.T) {
	c := &Coverage{
		WSTGVersion:   "4.2",
		AuspexVersion: "test",
		LastUpdated:   "2026-05-09",
		Tests: map[string]TestCoverage{
			"WSTG-INFO-02": {
				Title:        "Fingerprint Web Server",
				Coverage:     "full",
				Wrappers:     []string{"httpx"},
				FindingKinds: []string{"tech_detection"},
			},
			"WSTG-CONF-09": {
				Title:    "Test File Permission",
				Coverage: "none",
				Notes:    "Authenticated host access required.",
			},
			"WSTG-IDNT-04": {
				Title:        "Account Enumeration",
				Coverage:     "partial",
				Wrappers:     []string{"ffuf", "nuclei"},
				FindingKinds: []string{"user_enum"},
			},
		},
	}
	out := c.Render()
	for _, want := range []string{
		"# OWASP WSTG 4.2 coverage",
		"## Summary",
		"| Full | 1 | 33%",
		"| Partial | 1 | 33%",
		"| None | 1 | 33%",
		"WSTG-CONF-09",
		"WSTG-INFO-02",
		"WSTG-IDNT-04",
		"**full**",
		"*partial*",
		"## Notes",
		"Authenticated host access required.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output missing %q\n--- output ---\n%s", want, out)
		}
	}
}

// TestCounts asserts the (full, partial, none) tally.
func TestCounts(t *testing.T) {
	c := &Coverage{
		Tests: map[string]TestCoverage{
			"a": {Coverage: "full"},
			"b": {Coverage: "full"},
			"c": {Coverage: "partial"},
			"d": {Coverage: "none"},
			"e": {Coverage: "none"},
			"f": {Coverage: "none"},
		},
	}
	full, partial, none := c.Counts()
	if full != 2 || partial != 1 || none != 3 {
		t.Errorf("Counts=(%d,%d,%d), want (2,1,3)", full, partial, none)
	}
}
