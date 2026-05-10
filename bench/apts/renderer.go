// Package aptscoverage renders the OWASP APTS conformance
// matrix from bench/apts/coverage.yaml.
//
// The YAML shape is tiers -> families -> controls; each control
// has a coverage status (full / partial / planned / none) plus
// a "where" pointer to the file:line of the implementation.
package aptscoverage

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Coverage struct {
	APTSVersion   string          `yaml:"apts_version"`
	AuspexVersion string          `yaml:"auspex_version"`
	LastUpdated   string          `yaml:"last_updated"`
	Tiers         map[string]Tier `yaml:"tiers"`
}

type Tier struct {
	Name     string            `yaml:"name"`
	Status   string            `yaml:"status"` // conformant | partial | not_started
	Families map[string]Family `yaml:"families"`
}

type Family struct {
	Name     string             `yaml:"name"`
	Controls map[string]Control `yaml:"controls"`
}

type Control struct {
	Coverage string `yaml:"coverage"`
	Where    string `yaml:"where"`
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

// Counts returns the (full, partial, planned, none) tally
// across every control in every tier.
func (c *Coverage) Counts() (full, partial, planned, none int) {
	for _, t := range c.Tiers {
		for _, f := range t.Families {
			for _, ctrl := range f.Controls {
				switch ctrl.Coverage {
				case "full":
					full++
				case "partial":
					partial++
				case "planned":
					planned++
				case "none":
					none++
				}
			}
		}
	}
	return
}

func (c *Coverage) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# OWASP APTS conformance (%s)\n\n", c.APTSVersion)
	fmt.Fprintf(&b, "Auspex version: `%s` -- last updated `%s`.\n\n",
		c.AuspexVersion, c.LastUpdated)

	full, partial, planned, none := c.Counts()
	total := full + partial + planned + none
	fmt.Fprintln(&b, "## Summary")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Coverage | Count |")
	fmt.Fprintln(&b, "|---|---|")
	fmt.Fprintf(&b, "| Full | %d |\n", full)
	fmt.Fprintf(&b, "| Partial | %d |\n", partial)
	fmt.Fprintf(&b, "| Planned (v1) | %d |\n", planned)
	fmt.Fprintf(&b, "| None | %d |\n", none)
	fmt.Fprintf(&b, "| **Total controls mapped** | **%d** |\n\n", total)

	// Iterate tiers in stable order (tier_1, tier_2, tier_3).
	tierIDs := make([]string, 0, len(c.Tiers))
	for id := range c.Tiers {
		tierIDs = append(tierIDs, id)
	}
	sort.Strings(tierIDs)

	for _, tid := range tierIDs {
		t := c.Tiers[tid]
		fmt.Fprintf(&b, "## %s -- %s\n\n", t.Name, statusBadge(t.Status))

		famIDs := make([]string, 0, len(t.Families))
		for fid := range t.Families {
			famIDs = append(famIDs, fid)
		}
		sort.Strings(famIDs)

		fmt.Fprintln(&b, "| Family | Control | Coverage | Where |")
		fmt.Fprintln(&b, "|---|---|---|---|")
		for _, fid := range famIDs {
			fam := t.Families[fid]
			ctrlIDs := make([]string, 0, len(fam.Controls))
			for cid := range fam.Controls {
				ctrlIDs = append(ctrlIDs, cid)
			}
			sort.Strings(ctrlIDs)
			for _, cid := range ctrlIDs {
				ctrl := fam.Controls[cid]
				fmt.Fprintf(&b, "| %s -- %s | `%s` | %s | %s |\n",
					fid, fam.Name, cid, coverageBadge(ctrl.Coverage), ctrl.Where)
			}
		}
		b.WriteString("\n")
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
	case "none":
		return "none"
	}
	return c
}

func statusBadge(s string) string {
	switch s {
	case "conformant":
		return "**CONFORMANT**"
	case "partial":
		return "*partial*"
	case "not_started":
		return "_not started_"
	}
	return s
}
