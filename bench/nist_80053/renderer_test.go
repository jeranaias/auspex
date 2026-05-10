package nist80053coverage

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
	if len(c.Families) == 0 {
		t.Fatal("no families parsed")
	}
	full, partial, none := c.Counts()
	total := full + partial + none
	if total < 15 {
		t.Errorf("expected >=15 controls, got %d", total)
	}
	t.Logf("NIST 800-53 coverage: full=%d partial=%d none=%d total=%d",
		full, partial, none, total)
}

func TestRender_HasFamilyHeaders(t *testing.T) {
	c := &Coverage{
		NISTRevision:  "Rev 5",
		AuspexVersion: "test",
		LastUpdated:   "2026-05-09",
		Families: map[string]Family{
			"AC": {
				Name: "Access Control",
				Controls: map[string]Control{
					"AC-3": {Coverage: "full", Where: "13-check gate"},
					"AC-6": {Coverage: "full", Where: "RiskTier"},
				},
			},
			"AU": {
				Name: "Audit and Accountability",
				Controls: map[string]Control{
					"AU-2": {Coverage: "full", Where: "every gate decision"},
				},
			},
		},
	}
	out := c.Render()
	for _, want := range []string{
		"# NIST 800-53 Rev 5 control mapping",
		"## AC -- Access Control",
		"## AU -- Audit and Accountability",
		"`AC-3`",
		"`AU-2`",
		"What's NOT in this mapping",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output", want)
		}
	}
}
