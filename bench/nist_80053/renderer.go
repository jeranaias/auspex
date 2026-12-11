// Package nist80053coverage renders the NIST 800-53 Rev 5
// control mapping from bench/nist_80053/coverage.yaml.
package nist80053coverage

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Coverage struct {
	NISTRevision  string            `yaml:"nist_revision"`
	AuspexVersion string            `yaml:"auspex_version"`
	LastUpdated   string            `yaml:"last_updated"`
	Families      map[string]Family `yaml:"families"`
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

func (c *Coverage) Counts() (full, partial, none int) {
	for _, fam := range c.Families {
		for _, ctrl := range fam.Controls {
			switch ctrl.Coverage {
			case "full":
				full++
			case "partial":
				partial++
			case "none":
				none++
			}
		}
	}
	return
}

func (c *Coverage) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# NIST 800-53 %s control mapping\n\n", c.NISTRevision)
	fmt.Fprintf(&b, "Auspex version: `%s` -- last updated `%s`.\n\n",
		c.AuspexVersion, c.LastUpdated)

	full, partial, none := c.Counts()
	total := full + partial + none
	fmt.Fprintln(&b, "## Summary")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Coverage | Count |")
	fmt.Fprintln(&b, "|---|---|")
	fmt.Fprintf(&b, "| Full | %d |\n", full)
	fmt.Fprintf(&b, "| Partial | %d |\n", partial)
	fmt.Fprintf(&b, "| None | %d |\n", none)
	fmt.Fprintf(&b, "| **Total controls mapped** | **%d** |\n\n", total)

	famIDs := make([]string, 0, len(c.Families))
	for id := range c.Families {
		famIDs = append(famIDs, id)
	}
	sort.Strings(famIDs)

	for _, fid := range famIDs {
		fam := c.Families[fid]
		fmt.Fprintf(&b, "## %s -- %s\n\n", fid, fam.Name)
		fmt.Fprintln(&b, "| Control | Coverage | Where |")
		fmt.Fprintln(&b, "|---|---|---|")

		ctrlIDs := make([]string, 0, len(fam.Controls))
		for cid := range fam.Controls {
			ctrlIDs = append(ctrlIDs, cid)
		}
		sort.Strings(ctrlIDs)
		for _, cid := range ctrlIDs {
			ctrl := fam.Controls[cid]
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n",
				cid, coverageBadge(ctrl.Coverage), ctrl.Where)
		}
		b.WriteString("\n")
	}

	b.WriteString("## What's NOT in this mapping\n\n")
	b.WriteString("Auspex's substrate addresses the AC / AU / SC / SI ")
	b.WriteString("families. A full ATO package needs the rest of the ")
	b.WriteString("families (CA, CM, CP, IA, MA, MP, PE, PL, PS, RA, ")
	b.WriteString("SA, SR) which are deployment-specific and live in ")
	b.WriteString("the operator's own SSP.\n")

	return b.String()
}

func coverageBadge(c string) string {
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
