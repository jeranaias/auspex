// Package mitreattackcoverage renders the MITRE ATT&CK
// Enterprise technique-coverage matrix from
// bench/mitre_attack/coverage.yaml.
//
// Also exposes a NavigatorLayer() function that emits an
// ATT&CK Navigator JSON layer suitable for direct load into
// https://mitre-attack.github.io/attack-navigator/. AOs and
// 3PAOs read Navigator layers; emitting one is table stakes
// for federal credibility.
package mitreattackcoverage

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Coverage struct {
	ATTACKVersion string            `yaml:"attack_version"`
	AuspexVersion string            `yaml:"auspex_version"`
	LastUpdated   string            `yaml:"last_updated"`
	Tactics       map[string]Tactic `yaml:"tactics"`
}

type Tactic struct {
	Techniques map[string]Technique `yaml:"techniques"`
}

type Technique struct {
	Coverage string   `yaml:"coverage"`
	Wrappers []string `yaml:"wrappers,omitempty"`
	Notes    string   `yaml:"notes,omitempty"`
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

// Counts returns (full, partial, none) tallies across every
// technique in every tactic.
func (c *Coverage) Counts() (full, partial, none int) {
	for _, tac := range c.Tactics {
		for _, tech := range tac.Techniques {
			switch tech.Coverage {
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

// TacticsEngaged returns the count of tactics where at least
// one technique has coverage != "none".
func (c *Coverage) TacticsEngaged() int {
	n := 0
	for _, tac := range c.Tactics {
		for _, tech := range tac.Techniques {
			if tech.Coverage != "none" {
				n++
				break
			}
		}
	}
	return n
}

func (c *Coverage) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# MITRE ATT&CK Enterprise %s technique coverage\n\n",
		c.ATTACKVersion)
	fmt.Fprintf(&b, "Auspex version: `%s` -- last updated `%s`.\n\n",
		c.AuspexVersion, c.LastUpdated)

	full, partial, none := c.Counts()
	total := full + partial + none
	engaged := c.TacticsEngaged()

	fmt.Fprintln(&b, "## Summary")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Metric | Value |")
	fmt.Fprintln(&b, "|---|---|")
	fmt.Fprintf(&b, "| Tactics engaged | %d / %d |\n", engaged, len(c.Tactics))
	fmt.Fprintf(&b, "| Techniques (full) | %d |\n", full)
	fmt.Fprintf(&b, "| Techniques (partial) | %d |\n", partial)
	fmt.Fprintf(&b, "| Techniques (none) | %d |\n", none)
	fmt.Fprintf(&b, "| **Total techniques mapped** | **%d** |\n\n", total)

	tacIDs := make([]string, 0, len(c.Tactics))
	for id := range c.Tactics {
		tacIDs = append(tacIDs, id)
	}
	sort.Strings(tacIDs)

	for _, tid := range tacIDs {
		tac := c.Tactics[tid]
		fmt.Fprintf(&b, "## %s\n\n", strings.ToUpper(strings.ReplaceAll(tid, "_", " ")))
		fmt.Fprintln(&b, "| Technique | Coverage | Wrappers | Notes |")
		fmt.Fprintln(&b, "|---|---|---|---|")

		techIDs := make([]string, 0, len(tac.Techniques))
		for techID := range tac.Techniques {
			techIDs = append(techIDs, techID)
		}
		sort.Strings(techIDs)
		for _, techID := range techIDs {
			tech := tac.Techniques[techID]
			wraps := strings.Join(tech.Wrappers, ", ")
			if wraps == "" {
				wraps = "-"
			}
			notes := tech.Notes
			if notes == "" {
				notes = "-"
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n",
				techID, coverageBadge(tech.Coverage), wraps, notes)
		}
		b.WriteString("\n")
	}

	return b.String()
}

// NavigatorLayer emits an ATT&CK Navigator JSON layer with
// per-technique color and score corresponding to coverage:
//
//	full -> color #2ca02c, score 100
//	partial -> color #ff7f0e, score 50
//	none -> color #d62728, score 0
//
// Output is suitable for direct upload to
// https://mitre-attack.github.io/attack-navigator/.
func (c *Coverage) NavigatorLayer() ([]byte, error) {
	type navTechnique struct {
		TechniqueID string `json:"techniqueID"`
		Color       string `json:"color"`
		Score       int    `json:"score"`
		Comment     string `json:"comment,omitempty"`
	}
	type navLayer struct {
		Name        string         `json:"name"`
		Versions    map[string]any `json:"versions"`
		Domain      string         `json:"domain"`
		Techniques  []navTechnique `json:"techniques"`
		Layout      map[string]any `json:"layout,omitempty"`
		Description string         `json:"description,omitempty"`
	}

	layer := navLayer{
		Name: fmt.Sprintf("auspex %s coverage", c.AuspexVersion),
		Versions: map[string]any{
			"layer":     "4.5",
			"navigator": "5.0.0",
			"attack":    c.ATTACKVersion,
		},
		Domain:      "enterprise-attack",
		Description: "Auspex Enterprise ATT&CK technique coverage. Color: green=full, orange=partial, red=none.",
	}

	for _, tac := range c.Tactics {
		for techID, tech := range tac.Techniques {
			color, score := navColor(tech.Coverage)
			comment := tech.Notes
			if w := strings.Join(tech.Wrappers, ", "); w != "" {
				if comment != "" {
					comment += "; "
				}
				comment += "wrappers: " + w
			}
			layer.Techniques = append(layer.Techniques, navTechnique{
				TechniqueID: techID,
				Color:       color,
				Score:       score,
				Comment:     comment,
			})
		}
	}
	sort.Slice(layer.Techniques, func(i, j int) bool {
		return layer.Techniques[i].TechniqueID < layer.Techniques[j].TechniqueID
	})

	return json.MarshalIndent(layer, "", "  ")
}

func navColor(coverage string) (string, int) {
	switch coverage {
	case "full":
		return "#2ca02c", 100
	case "partial":
		return "#ff7f0e", 50
	case "none":
		return "#d62728", 0
	}
	return "#cccccc", 0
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
