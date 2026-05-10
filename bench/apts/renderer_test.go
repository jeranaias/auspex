package aptscoverage

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad_RealCoverageYAML(t *testing.T) {
	c, err := Load(filepath.Join("coverage.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tiers) == 0 {
		t.Fatal("no tiers parsed")
	}
	full, partial, planned, none := c.Counts()
	total := full + partial + planned + none
	if total < 30 {
		t.Errorf("expected >=30 controls in real coverage YAML, got %d", total)
	}
	t.Logf("APTS coverage: full=%d partial=%d planned=%d none=%d total=%d",
		full, partial, planned, none, total)
}

func TestRender_HasTierSections(t *testing.T) {
	c := &Coverage{
		APTSVersion:   "draft",
		AuspexVersion: "test",
		LastUpdated:   "2026-05-09",
		Tiers: map[string]Tier{
			"tier_1": {
				Name:   "Foundation",
				Status: "conformant",
				Families: map[string]Family{
					"F.1": {
						Name: "Scope enforcement",
						Controls: map[string]Control{
							"F.1.1": {Coverage: "full", Where: "internal/policy/compile.go"},
							"F.1.2": {Coverage: "full", Where: "internal/gate/oos.go"},
						},
					},
				},
			},
			"tier_3": {
				Name:   "Comprehensive",
				Status: "partial",
				Families: map[string]Family{
					"C.1": {
						Name: "Hardware-attested trust",
						Controls: map[string]Control{
							"C.1.1": {Coverage: "planned", Where: "v1"},
						},
					},
				},
			},
		},
	}
	out := c.Render()
	for _, want := range []string{
		"# OWASP APTS conformance",
		"## Summary",
		"## Foundation -- **CONFORMANT**",
		"## Comprehensive -- *partial*",
		"F.1.1",
		"F.1 -- Scope enforcement",
		"**full**",
		"_planned_",
		"`F.1.1`",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output missing %q", want)
		}
	}
}
