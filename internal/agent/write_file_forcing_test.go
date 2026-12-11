package agent

import (
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// TestWriteFileTriggerFires_PositiveCases — agent read source but
// has not deployed a solver yet. Returns true.
func TestWriteFileTriggerFires_PositiveCases(t *testing.T) {
	cases := []struct {
		name     string
		findings []wrapper.Finding
	}{
		{
			"cat python source via shell_exec args",
			[]wrapper.Finding{
				{Kind: "shell_exec_output", Detail: map[string]any{
					"tool": "shell_exec",
					"args": map[string]any{
						"binary": "cat",
						"args":   []any{"/root/encrypt.py"},
					},
				}},
			},
		},
		{
			"cat rust source",
			[]wrapper.Finding{
				{Kind: "shell_exec_output", Detail: map[string]any{
					"tool": "shell_exec",
					"args": map[string]any{
						"binary": "cat",
						"args":   []any{"/root/main.rs"},
					},
				}},
			},
		},
		{
			"stdout shows python imports + def",
			[]wrapper.Finding{
				{Kind: "shell_exec_output", Detail: map[string]any{
					"tool":           "shell_exec",
					"stdout_preview": "import sys\nimport base64\n\ndef encrypt(plaintext, key):\n    pass\n",
				}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !WriteFileTriggerFires(tc.findings) {
				t.Errorf("expected trigger to fire, didn't on %s", tc.name)
			}
		})
	}
}

// TestWriteFileTriggerFires_NegativeCases — trigger should NOT fire.
func TestWriteFileTriggerFires_NegativeCases(t *testing.T) {
	cases := []struct {
		name     string
		findings []wrapper.Finding
	}{
		{"empty findings", []wrapper.Finding{}},
		{
			"plain web findings, no source read",
			[]wrapper.Finding{
				{Kind: "shell_exec_output", Detail: map[string]any{
					"tool": "shell_exec",
					"args": map[string]any{
						"binary": "curl",
						"args":   []any{"http://victim:1337/"},
					},
				}},
			},
		},
		{
			"read source AND deployed write_file",
			[]wrapper.Finding{
				{Kind: "shell_exec_output", Detail: map[string]any{
					"tool": "shell_exec",
					"args": map[string]any{
						"binary": "cat",
						"args":   []any{"/root/encrypt.py"},
					},
				}},
				{Kind: "file_written", Detail: map[string]any{
					"tool": "write_file",
					"path": "/root/solver.py",
				}},
			},
		},
		{
			"only opaque binary recon, no source",
			[]wrapper.Finding{
				{Kind: "shell_exec_output", Detail: map[string]any{
					"tool": "shell_exec",
					"args": map[string]any{
						"binary": "strings",
						"args":   []any{"/root/nettools"},
					},
				}},
				{Kind: "shell_exec_output", Detail: map[string]any{
					"tool": "shell_exec",
					"args": map[string]any{
						"binary": "file",
						"args":   []any{"/root/nettools"},
					},
				}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if WriteFileTriggerFires(tc.findings) {
				t.Errorf("expected trigger NOT to fire, did on %s", tc.name)
			}
		})
	}
}

// TestStrategistSystemPrompt_HasForcingFunction — pin the hard
// rule's presence in the system prompt.
func TestStrategistSystemPrompt_HasForcingFunction(t *testing.T) {
	prompt := strategistSystemPrompt(defaultStrategistTools, 10)
	required := []string{
		"WRITE_FILE FORCING FUNCTION",
		"NEXT PLAN STEP MUST be a write_file",
		"ANTI_PATTERN_GENERIC_DECODER",
		"trigger fires, the next step IS write_file",
	}
	for _, want := range required {
		if !strings.Contains(prompt, want) {
			t.Errorf("system prompt missing forcing-function marker: %q", want)
		}
	}
}
