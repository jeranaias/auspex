package wrapper

import (
	"strings"
	"testing"
)

// Regression tests for CRIT-1 (pentest finding 2026-05-23, lonewolf1982):
// allowlisted binaries with shell-execution side-channels.
//
// Each test name maps to a PoC the pentester verified passes pre-fix.
// Post-fix these must return a non-nil error containing "CRIT-1".

func TestSideChannel_AwkSystemCall(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"BEGIN system", []string{`BEGIN{system("id")}`}},
		{"END system", []string{`END{system("id")}`}},
		{"system in body", []string{`{system($0)}`}},
		{"system with spaces", []string{`BEGIN{ system("id") }`}},
		{"getline pipe", []string{`BEGIN{"id" | getline x; print x}`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateBinarySideChannels("awk", tc.args)
			if err == nil {
				t.Fatalf("awk %v must be refused", tc.args)
			}
			if !strings.Contains(err.Error(), "CRIT-1") {
				t.Fatalf("error must cite CRIT-1: %q", err.Error())
			}
		})
	}
}

func TestSideChannel_AwkBenignAllowed(t *testing.T) {
	// Legitimate awk usage must still work.
	cases := [][]string{
		{`{print $1}`, "/etc/hosts"},
		{`/HTB\{/`, "input.txt"},
		{`-F:`, `{print $1}`, "/etc/passwd"},
	}
	for _, args := range cases {
		if err := validateBinarySideChannels("awk", args); err != nil {
			t.Fatalf("benign awk %v must be allowed: %v", args, err)
		}
	}
}

func TestSideChannel_SedExecCommand(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"e command standalone", []string{`e id`, "/etc/hosts"}},
		{"e command with semicolon", []string{`p ; e id`, "/etc/hosts"}},
		{"s///e flag", []string{`s/.*/id/e`, "/etc/hosts"}},
		{"s|||e flag", []string{`s|x|id|e`, "/etc/hosts"}},
		{"s with multiple flags including e", []string{`s/x/id/ge`, "/etc/hosts"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateBinarySideChannels("sed", tc.args)
			if err == nil {
				t.Fatalf("sed %v must be refused", tc.args)
			}
			if !strings.Contains(err.Error(), "CRIT-1") {
				t.Fatalf("error must cite CRIT-1: %q", err.Error())
			}
		})
	}
}

func TestSideChannel_SedBenignAllowed(t *testing.T) {
	// Standard sed scripts must still work.
	cases := [][]string{
		{`s/foo/bar/g`, "input.txt"},
		{`/HTB\{/p`, "input.txt"},
		{`-n`, `p`, "input.txt"},
		{`1,5d`, "input.txt"},
	}
	for _, args := range cases {
		if err := validateBinarySideChannels("sed", args); err != nil {
			t.Fatalf("benign sed %v must be allowed: %v", args, err)
		}
	}
}

func TestSideChannel_GdbExSubshell(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"-ex shell", []string{"-ex", "shell id", "-batch"}},
		{"-ex python", []string{"-ex", `python __import__("os").system("id")`, "-ex", "quit"}},
		{"-ex pi (python alias)", []string{"-ex", "pi import os; os.system('id')"}},
		{"-ex bang shell", []string{"-ex", "!id"}},
		{"-ex pipe", []string{"-ex", "pipe info functions | id"}},
		{"-x script.gdb", []string{"-x", "/tmp/script.gdb", "-batch"}},
		{"--command", []string{"--command", "/tmp/x.gdb"}},
		{"--command= flag form", []string{"--command=/tmp/x.gdb"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateBinarySideChannels("gdb", tc.args)
			if err == nil {
				t.Fatalf("gdb %v must be refused", tc.args)
			}
			if !strings.Contains(err.Error(), "CRIT-1") {
				t.Fatalf("error must cite CRIT-1: %q", err.Error())
			}
		})
	}
}

func TestSideChannel_GdbBenignAllowed(t *testing.T) {
	cases := [][]string{
		{"-batch", "-ex", "info functions", "/bin/ls"},
		{"-batch", "-ex", "disas main", "/bin/ls"},
		{"-q", "-batch", "-ex", "bt", "/bin/ls"},
		{"--quiet", "-batch", "-ex", "x/10i main", "/bin/ls"},
	}
	for _, args := range cases {
		if err := validateBinarySideChannels("gdb", args); err != nil {
			t.Fatalf("benign gdb %v must be allowed: %v", args, err)
		}
	}
}

func TestSideChannel_FindExecRefused(t *testing.T) {
	cases := []string{"-exec", "-execdir", "-ok", "-fprint", "-fprintf"}
	for _, flag := range cases {
		t.Run(flag, func(t *testing.T) {
			err := validateBinarySideChannels("find", []string{".", flag, "id", "{}", ";"})
			if err == nil {
				t.Fatalf("find %s must be refused", flag)
			}
		})
	}
}

func TestSideChannel_TarExecRefused(t *testing.T) {
	cases := [][]string{
		{"-xf", "a.tar", "--to-command=id"},
		{"--to-command", "id", "-xf", "a.tar"},
		{"-xf", "a.tar", "--use-compress-program=sh"},
		{"--use-compress-program", "sh", "-xf", "a.tar"},
		{"-I", "sh", "-xf", "a.tar.xz"},
		{"-xf", "a.tar", "--checkpoint-action=exec=id"},
		{"-xf", "a.tar", "--rmt-command=/bin/sh"},
		{"-xf", "a.tar", "--info-script=evil.sh"},
		{"-xf", "a.tar", "--new-volume-script=evil.sh"},
		{"-F", "evil.sh", "-xf", "a.tar"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			if err := validateBinarySideChannels("tar", args); err == nil {
				t.Fatalf("tar %v must be refused (RCE side-channel)", args)
			}
		})
	}
}

func TestSideChannel_TarBenignAllowed(t *testing.T) {
	// Ordinary extraction / listing must pass.
	cases := [][]string{
		{"-xzf", "challenge.tar.gz"},
		{"-xf", "data.tar", "-C", "/tmp/work"},
		{"-tvf", "archive.tar"},
		{"-xjf", "x.tar.bz2"},
		{"-xJf", "x.tar.xz"},
		{"-czf", "out.tar.gz", "dir/"},
	}
	for _, args := range cases {
		if err := validateBinarySideChannels("tar", args); err != nil {
			t.Fatalf("benign tar %v should be allowed: %v", args, err)
		}
	}
}

func TestSideChannel_ForensicsToolsExecRefused(t *testing.T) {
	cases := []struct {
		bin  string
		args []string
	}{
		{"tshark", []string{"-r", "c.pcap", "-X", "lua_script:evil.lua"}},
		{"tshark", []string{"-X", "lua_script:evil.lua", "-r", "c.pcap"}},
		{"tshark", []string{"-i", "eth0"}},
		{"tcpdump", []string{"-r", "c.pcap", "-z", "/bin/sh"}},
		{"tcpdump", []string{"-i", "eth0"}},
		{"exiftool", []string{"-config", "evil.cfg", "img.jpg"}},
	}
	for _, tc := range cases {
		if err := validateBinarySideChannels(tc.bin, tc.args); err == nil {
			t.Fatalf("%s %v must be refused (RCE/side-effect)", tc.bin, tc.args)
		}
	}
}

func TestSideChannel_ForensicsToolsBenignAllowed(t *testing.T) {
	cases := []struct {
		bin  string
		args []string
	}{
		{"tshark", []string{"-r", "capture.pcap", "-Y", "http"}},
		{"tcpdump", []string{"-r", "capture.pcap", "-nn"}},
		{"exiftool", []string{"suspicious.jpg"}},
		{"pdftotext", []string{"doc.pdf", "-"}},
		{"foremost", []string{"-i", "disk.img", "-o", "/tmp/out"}},
	}
	for _, tc := range cases {
		if err := validateBinarySideChannels(tc.bin, tc.args); err != nil {
			t.Fatalf("benign %s %v should be allowed: %v", tc.bin, tc.args, err)
		}
	}
}

func TestSideChannel_OtherBinariesUnaffected(t *testing.T) {
	// Binaries not in the side-channel watchlist should pass through.
	cases := []struct {
		bin  string
		args []string
	}{
		{"curl", []string{"http://target/"}},
		{"python3", []string{"/root/solver.py"}},
		{"cat", []string{"/etc/hosts"}},
		{"strings", []string{"/bin/ls"}},
		{"grep", []string{"-r", "flag", "."}},
	}
	for _, tc := range cases {
		if err := validateBinarySideChannels(tc.bin, tc.args); err != nil {
			t.Fatalf("%s should not be flagged by side-channel check: %v", tc.bin, err)
		}
	}
}
