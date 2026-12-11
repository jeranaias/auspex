package agent

import (
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

func TestTemperatureForFindings(t *testing.T) {
	cases := []struct {
		name     string
		findings []wrapper.Finding
		want     float32
	}{
		{
			name:     "no findings -- default 0.4",
			findings: nil,
			want:     0.4,
		},
		{
			name: "unrelated findings only -- default 0.4",
			findings: []wrapper.Finding{
				{Kind: "shell_exec_output"},
				{Kind: "http_response"},
			},
			want: 0.4,
		},
		{
			name: "solver_ran_no_flag present -- bump to 0.8",
			findings: []wrapper.Finding{
				{Kind: "shell_exec_output"},
				{Kind: "solver_ran_no_flag", Title: "python3 solver ran but produced no flag-shaped output: /root/solver.py"},
			},
			want: 0.8,
		},
		{
			name: "solver_ran_no_flag is the only finding -- bump to 0.8",
			findings: []wrapper.Finding{
				{Kind: "solver_ran_no_flag"},
			},
			want: 0.8,
		},
		{
			name: "ctf_flag plus solver_ran_no_flag -- still bump (ordering does not matter)",
			findings: []wrapper.Finding{
				{Kind: "ctf_flag", Asset: "HTB{x}"},
				{Kind: "solver_ran_no_flag"},
			},
			want: 0.8,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := temperatureForFindings(tc.findings)
			if got != tc.want {
				t.Errorf("temperatureForFindings = %v, want %v", got, tc.want)
			}
		})
	}
}
