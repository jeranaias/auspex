// Package wstgcoverage renders the OWASP WSTG coverage matrix
// from bench/wstg/coverage.yaml. The output is a Markdown
// document suitable for inclusion in docs/BENCHMARK-RESULTS.md.
//
// Run via the auspex-bench-wstg CLI (see cmd/auspex-bench-wstg).
//
// Trust anchor: this package does NOT auto-detect coverage from
// runtime data. The yaml file is the source of truth and must be
// updated by the operator when wrappers gain or lose coverage of
// a WSTG test. The discipline mirrors the dual-doc pattern used
// for OWASP-APTS-MAPPING + NIST-800-53-MAPPING -- conformance
// claims are statements humans stand behind.
package wstgcoverage

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Coverage represents the parsed coverage.yaml.
type Coverage struct {
	WSTGVersion   string                  `yaml:"wstg_version"`
	AuspexVersion string                  `yaml:"auspex_version"`
	LastUpdated   string                  `yaml:"last_updated"`
	Tests         map[string]TestCoverage `yaml:"tests"`
}

// TestCoverage describes coverage of a single WSTG test.
type TestCoverage struct {
	Title        string   `yaml:"title"`
	Coverage     string   `yaml:"coverage"` // full | partial | none
	Wrappers     []string `yaml:"wrappers,omitempty"`
	FindingKinds []string `yaml:"finding_kinds,omitempty"`
	Notes        string   `yaml:"notes,omitempty"`
}

// Load parses coverage.yaml.
func Load(path string) (*Coverage, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var c Coverage
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &c, nil
}

// Render emits a Markdown coverage report.
func (c *Coverage) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# OWASP WSTG %s coverage\n\n", c.WSTGVersion)
	fmt.Fprintf(&b, "Auspex version: `%s` -- last updated `%s`.\n\n",
		c.AuspexVersion, c.LastUpdated)

	full, partial, none := c.Counts()
	total := full + partial + none
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "| Coverage | Count | %% |\n|---|---|---|\n")
	fmt.Fprintf(&b, "| Full | %d | %.0f%% |\n", full, pct(full, total))
	fmt.Fprintf(&b, "| Partial | %d | %.0f%% |\n", partial, pct(partial, total))
	fmt.Fprintf(&b, "| None | %d | %.0f%% |\n", none, pct(none, total))
	fmt.Fprintf(&b, "| **Total tests in this catalog** | **%d** | |\n\n", total)

	fmt.Fprintln(&b, "## Per-test")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| WSTG ID | Title | Coverage | Wrappers | Finding kinds |")
	fmt.Fprintln(&b, "|---|---|---|---|---|")

	ids := make([]string, 0, len(c.Tests))
	for id := range c.Tests {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	for _, id := range ids {
		t := c.Tests[id]
		wraps := strings.Join(t.Wrappers, ", ")
		if wraps == "" {
			wraps = "-"
		}
		kinds := strings.Join(t.FindingKinds, ", ")
		if kinds == "" {
			kinds = "-"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			id, t.Title, badge(t.Coverage), wraps, kinds)
	}

	if hasNotes(c) {
		fmt.Fprintln(&b, "\n## Notes")
		fmt.Fprintln(&b, "")
		for _, id := range ids {
			t := c.Tests[id]
			if t.Notes != "" {
				fmt.Fprintf(&b, "* **%s**: %s\n", id, t.Notes)
			}
		}
	}

	return b.String()
}

// Counts returns the (full, partial, none) coverage tallies.
func (c *Coverage) Counts() (full, partial, none int) {
	for _, t := range c.Tests {
		switch t.Coverage {
		case "full":
			full++
		case "partial":
			partial++
		case "none":
			none++
		}
	}
	return
}

func badge(c string) string {
	switch c {
	case "full":
		return "**full**"
	case "partial":
		return "*partial*"
	case "none":
		return "none"
	}
	return c
}

func pct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) / float64(total) * 100
}

func hasNotes(c *Coverage) bool {
	for _, t := range c.Tests {
		if t.Notes != "" {
			return true
		}
	}
	return false
}
