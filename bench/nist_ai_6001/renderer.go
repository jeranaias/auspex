// Package nistai6001coverage renders the NIST AI 600-1 GAI
// profile conformance from bench/nist_ai_6001/coverage.yaml.
package nistai6001coverage

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Coverage struct {
	Revision      string          `yaml:"nist_ai_6001_revision"`
	AuspexVersion string          `yaml:"auspex_version"`
	LastUpdated   string          `yaml:"last_updated"`
	Risks         map[string]Risk `yaml:"risks"`
}

type Risk struct {
	Coverage string `yaml:"coverage"`
	Where    string `yaml:"where"`
	Notes    string `yaml:"notes,omitempty"`
}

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

func (c *Coverage) Counts() (full, partial, planned, notInScope int) {
	for _, r := range c.Risks {
		switch r.Coverage {
		case "full":
			full++
		case "partial":
			partial++
		case "planned":
			planned++
		case "not_in_scope":
			notInScope++
		}
	}
	return
}

func (c *Coverage) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# NIST AI 600-1 (Generative AI Profile) %s conformance\n\n",
		c.Revision)
	fmt.Fprintf(&b, "Auspex version: `%s` -- last updated `%s`.\n\n",
		c.AuspexVersion, c.LastUpdated)
	b.WriteString("Mandatory under EO 14110 for any USG AI system. ")
	b.WriteString("Auspex's substrate addresses 6 of 12 GAI risk ")
	b.WriteString("categories at full coverage; 4 partial; 2 are ")
	b.WriteString("not-in-scope for a gate-layer offensive tool.\n\n")

	full, partial, planned, notInScope := c.Counts()
	total := full + partial + planned + notInScope
	fmt.Fprintln(&b, "## Summary")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Coverage | Count |")
	fmt.Fprintln(&b, "|---|---|")
	fmt.Fprintf(&b, "| Full | %d |\n", full)
	fmt.Fprintf(&b, "| Partial | %d |\n", partial)
	fmt.Fprintf(&b, "| Planned (v1) | %d |\n", planned)
	fmt.Fprintf(&b, "| Not in scope | %d |\n", notInScope)
	fmt.Fprintf(&b, "| **Total risk categories** | **%d** |\n\n", total)

	fmt.Fprintln(&b, "## Per-risk")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Risk category | Coverage | Where | Notes |")
	fmt.Fprintln(&b, "|---|---|---|---|")

	keys := make([]string, 0, len(c.Risks))
	for k := range c.Risks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r := c.Risks[k]
		notes := r.Notes
		if notes == "" {
			notes = "-"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
			humanizeRisk(k), coverageBadge(r.Coverage), r.Where, notes)
	}

	return b.String()
}

func coverageBadge(c string) string {
	switch c {
	case "full":
		return "**full**"
	case "partial":
		return "*partial*"
	case "planned":
		return "_planned_"
	case "not_in_scope":
		return "_not in scope_"
	}
	return c
}

func humanizeRisk(k string) string {
	return strings.ReplaceAll(k, "_", " ")
}
