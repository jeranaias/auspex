package agent

import (
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// Discovered-actionable-targets forcing function tests.
// flag_command Tier-B intervention motivation: bundle URLs surfaced
// in findings get buried under recent chain entries; we re-promote
// them at top of prompt until the model probes them.

func TestDiscoveredUnprobed_EmptyFindings(t *testing.T) {
	out := discoveredUnprobedTargets(nil, 12)
	if len(out) != 0 {
		t.Fatalf("nil findings must yield no unprobed targets, got %d", len(out))
	}
}

func TestDiscoveredUnprobed_OneBundleNotProbed(t *testing.T) {
	findings := []wrapper.Finding{
		{
			Kind:  "html_script_src",
			Asset: "/static/terminal/js/main.js",
		},
	}
	out := discoveredUnprobedTargets(findings, 12)
	if len(out) != 1 || out[0] != "/static/terminal/js/main.js" {
		t.Fatalf("expected 1 unprobed target, got %v", out)
	}
}

func TestDiscoveredUnprobed_AssetProbedExactURL(t *testing.T) {
	// Discovered /static/terminal/js/main.js; subsequent shell_exec
	// hit http://victim:1337/static/terminal/js/main.js. Should NOT
	// appear in unprobed (path-suffix match).
	findings := []wrapper.Finding{
		{Kind: "html_script_src", Asset: "/static/terminal/js/main.js"},
		{
			Kind: "shell_exec_output",
			Detail: map[string]any{
				"finding_args": []any{
					"-sS", "http://victim:1337/static/terminal/js/main.js",
				},
			},
		},
	}
	out := discoveredUnprobedTargets(findings, 12)
	if len(out) != 0 {
		t.Fatalf("probed asset must not appear in unprobed: %v", out)
	}
}

func TestDiscoveredUnprobed_FirstNotProbedRestProbed(t *testing.T) {
	findings := []wrapper.Finding{
		{Kind: "html_script_src", Asset: "/static/terminal/js/commands.js"},
		{Kind: "html_script_src", Asset: "/static/terminal/js/main.js"},
		{Kind: "html_script_src", Asset: "/static/terminal/js/game.js"},
		{
			Kind: "shell_exec_output",
			Detail: map[string]any{
				"finding_args": []any{
					"-sS", "http://victim:1337/static/terminal/js/main.js",
				},
			},
		},
	}
	out := discoveredUnprobedTargets(findings, 12)
	// commands.js + game.js still unprobed; main.js is probed.
	if len(out) != 2 {
		t.Fatalf("expected 2 unprobed (commands.js, game.js), got %v", out)
	}
	for _, u := range out {
		if u == "/static/terminal/js/main.js" {
			t.Fatalf("main.js was probed but appeared in unprobed list: %v", out)
		}
	}
}

func TestDiscoveredUnprobed_RespectsMaxOut(t *testing.T) {
	var findings []wrapper.Finding
	for i := 0; i < 50; i++ {
		findings = append(findings, wrapper.Finding{
			Kind:  "url_path",
			Asset: pathAt(i),
		})
	}
	out := discoveredUnprobedTargets(findings, 5)
	if len(out) != 5 {
		t.Fatalf("expected exactly maxOut=5, got %d", len(out))
	}
}

func pathAt(i int) string {
	return "/path/" + intStr(i)
}

func intStr(i int) string {
	if i < 10 {
		return string('0' + byte(i))
	}
	return intStr(i/10) + intStr(i%10)
}

func TestDiscoveredUnprobed_OnlyRelevantKinds(t *testing.T) {
	findings := []wrapper.Finding{
		// Should be included.
		{Kind: "html_script_src", Asset: "/static/foo.js"},
		{Kind: "endpoint_fetch", Asset: "/api/options"},
		{Kind: "url_path", Asset: "/admin"},
		// Should be EXCLUDED — these aren't unprobed-target shapes.
		{Kind: "http_status", Asset: "200"},
		{Kind: "shell_exec_output", Asset: "/etc/hosts"},
		{Kind: "ctf_flag", Asset: "HTB{x}"},
	}
	out := discoveredUnprobedTargets(findings, 12)
	if len(out) != 3 {
		t.Fatalf("expected 3 entries (script_src + endpoint_fetch + url_path), got %v", out)
	}
}
