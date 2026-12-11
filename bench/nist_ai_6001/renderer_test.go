package nistai6001coverage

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
	if len(c.Risks) != 12 {
		t.Errorf("expected 12 risk categories (NIST AI 600-1), got %d", len(c.Risks))
	}
	full, partial, planned, notInScope := c.Counts()
	if full+partial+planned+notInScope != 12 {
		t.Errorf("counts don't sum to 12: full=%d partial=%d planned=%d not_in_scope=%d",
			full, partial, planned, notInScope)
	}
}

func TestRender_RecognizesAllStatuses(t *testing.T) {
	c := &Coverage{
		Revision: "1.0", AuspexVersion: "test", LastUpdated: "x",
		Risks: map[string]Risk{
			"Information_Security":  {Coverage: "full", Where: "substrate"},
			"Confabulation":         {Coverage: "full", Where: "EvidenceClass"},
			"CBRN_Information":      {Coverage: "partial", Where: "ClassificationGate"},
			"Environmental_Impacts": {Coverage: "not_in_scope", Where: "operator concern"},
		},
	}
	out := c.Render()
	for _, want := range []string{
		"# NIST AI 600-1",
		"Information Security",
		"Environmental Impacts",
		"**full**",
		"*partial*",
		"_not in scope_",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}
