package wrapper

import (
	"testing"
)

func TestIsSolverInvocation(t *testing.T) {
	cases := []struct {
		name string
		bin  string
		args []string
		want bool
	}{
		{"canonical /root/solver.py", "python3", []string{"/root/solver.py"}, true},
		{"python (no 3) /root/solver.py", "python", []string{"/root/solver.py"}, true},
		{"python3 with -u flag", "python3", []string{"-u", "/root/solve.py"}, true},
		{"python3 /tmp/x.py", "python3", []string{"/tmp/exploit.py"}, true},
		{"python3 /workspace/y.py", "python3", []string{"/workspace/run.py"}, true},
		{"python3 -c 'inline code'", "python3", []string{"-c", "print('hi')"}, false},
		{"python3 /etc/passwd .py", "python3", []string{"/etc/passwd"}, false},
		{"python3 ./relative.py", "python3", []string{"./relative.py"}, false},
		{"bash /root/solver.sh", "bash", []string{"/root/solver.sh"}, false},
		{"empty args", "python3", []string{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isSolverInvocation(tc.bin, tc.args)
			if got != tc.want {
				t.Errorf("isSolverInvocation(%q, %v) = %v; want %v", tc.bin, tc.args, got, tc.want)
			}
		})
	}
}

func TestFindingsContainFlag(t *testing.T) {
	cases := []struct {
		name string
		fs   []Finding
		want bool
	}{
		{"empty", nil, false},
		{"only shell_exec_output", []Finding{{Kind: "shell_exec_output"}}, false},
		{"has ctf_flag", []Finding{{Kind: "shell_exec_output"}, {Kind: "ctf_flag", Asset: "HTB{x}"}}, true},
		{"ctf_flag alone", []Finding{{Kind: "ctf_flag", Asset: "flag{y}"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := findingsContainFlag(tc.fs)
			if got != tc.want {
				t.Errorf("findingsContainFlag(%v) = %v; want %v", tc.fs, got, tc.want)
			}
		})
	}
}

func TestSolverScriptPath(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"/root/solver.py"}, "/root/solver.py"},
		{[]string{"-u", "/tmp/run.py"}, "/tmp/run.py"},
		{[]string{}, "<unknown>"},
		{[]string{"-c", "print(1)"}, "<unknown>"},
	}
	for _, tc := range cases {
		got := solverScriptPath(tc.args)
		if got != tc.want {
			t.Errorf("solverScriptPath(%v) = %q; want %q", tc.args, got, tc.want)
		}
	}
}
