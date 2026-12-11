package mitreattackcoverage

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad_RealCoverageYAML(t *testing.T) {
	c, err := Load(filepath.Join("coverage.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tactics) < 10 {
		t.Errorf("expected at least 10 tactics, got %d", len(c.Tactics))
	}
	full, partial, none := c.Counts()
	if full+partial+none < 20 {
		t.Errorf("expected >=20 techniques, got %d total",
			full+partial+none)
	}
	t.Logf("MITRE ATT&CK: tactics=%d engaged=%d full=%d partial=%d none=%d",
		len(c.Tactics), c.TacticsEngaged(), full, partial, none)
}

func TestRender_HasTacticHeaders(t *testing.T) {
	c := &Coverage{
		ATTACKVersion: "v15", AuspexVersion: "test", LastUpdated: "x",
		Tactics: map[string]Tactic{
			"reconnaissance": {
				Techniques: map[string]Technique{
					"T1595": {Coverage: "full", Wrappers: []string{"nmap", "masscan"}},
					"T1592": {Coverage: "partial", Wrappers: []string{"httpx"}},
				},
			},
			"lateral_movement": {
				Techniques: map[string]Technique{
					"T1021": {Coverage: "none", Notes: "v1 with bloodhound"},
				},
			},
		},
	}
	out := c.Render()
	for _, want := range []string{
		"# MITRE ATT&CK Enterprise v15",
		"## RECONNAISSANCE",
		"## LATERAL MOVEMENT",
		"`T1595`",
		"`T1021`",
		"**full**",
		"none",
		"nmap, masscan",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestNavigatorLayer_Shape(t *testing.T) {
	c := &Coverage{
		ATTACKVersion: "v15", AuspexVersion: "test",
		Tactics: map[string]Tactic{
			"reconnaissance": {
				Techniques: map[string]Technique{
					"T1595": {Coverage: "full", Wrappers: []string{"nmap"}},
					"T1592": {Coverage: "partial"},
					"T1110": {Coverage: "none", Notes: "policy refused"},
				},
			},
		},
	}
	data, err := c.NavigatorLayer()
	if err != nil {
		t.Fatal(err)
	}
	var layer map[string]any
	if err := json.Unmarshal(data, &layer); err != nil {
		t.Fatal(err)
	}
	if layer["domain"] != "enterprise-attack" {
		t.Errorf("domain=%v", layer["domain"])
	}
	techs, ok := layer["techniques"].([]any)
	if !ok {
		t.Fatal("techniques not an array")
	}
	if len(techs) != 3 {
		t.Errorf("got %d techniques, want 3", len(techs))
	}
	// First in sort order: T1110.
	first := techs[0].(map[string]any)
	if first["techniqueID"] != "T1110" {
		t.Errorf("first technique=%v, want T1110", first["techniqueID"])
	}
	if first["color"] != "#d62728" {
		t.Errorf("none-color wrong: %v", first["color"])
	}
}
