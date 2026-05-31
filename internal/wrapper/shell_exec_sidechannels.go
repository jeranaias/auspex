package wrapper

import (
	"fmt"
	"regexp"
	"strings"
)

// CRIT-1 hardening (pentest finding 2026-05-23): several allowlisted
// binaries expose shell-execution side-channels that bypass the
// shell-metachar reject list. This file enforces per-binary content
// validation BEFORE the binary runs.
//
// Pentester PoC summary (lonewolf1982):
//   awk 'BEGIN{system("id")}'                -> RCE via libc system()
//   sed 'e id' file                          -> RCE via GNU sed `e` cmd
//   sed 's/x/y/e' file                       -> RCE via `e` flag on s///
//   gdb -ex 'shell id' -batch                -> RCE via gdb's shell cmd
//   gdb -ex 'python __import__("os").system("id")' -ex quit -> RCE via gdb python
//   find . -exec id {} \;                    -> RCE via exec (find not in
//                                               allowlist today; included
//                                               for completeness)
//
// Defense: refuse args that carry these constructs. Note this is
// content-based; the binary itself stays allowlisted because the
// non-RCE invocations are legitimate (awk for text processing, sed
// for stream edits, gdb for binary debugging).

// awkSystemPattern catches awk's two RCE side-channels:
//   - system(...) call
//   - `cmd` | getline / getline cmd / "cmd" | getline x
var awkSystemPattern = regexp.MustCompile(
	`\bsystem\s*\(` + // system("...")
		`|` +
		`\bgetline\b.*\|` + // getline ... |
		`|` +
		`\|\s*getline\b`, // ... | getline
)

// sedExecPattern catches GNU sed's RCE side-channels:
//   - `e cmd`           (execute on each pattern-space)
//   - `s/.../.../e`      (e flag on substitute -- run replacement as cmd)
//   - `s/.../.../<flags>e<more>`  (e among other flags)
//
// The `e` command is distinct from `e<filename>` (read file -- still
// allowed if not followed by space-and-shell-content); we refuse all
// uses of the `e` command form to be safe. Files are read fine via
// `r filename`.
var sedExecPattern = regexp.MustCompile(
	`(?:^|[\s;])e[\s;]` + // standalone `e cmd` form
		`|` +
		`s[/!|@#].*?[/!|@#].*?[/!|@#][gpimwIM0-9]*e`, // s///e flag
)

// gdbExecPattern catches gdb's RCE side-channels embedded in a -ex
// argument. Matched against the first whitespace-trimmed token of the
// arg. Refused commands:
//
//	shell <cmd>                  -- shell command
//	python <code>                -- full python interpreter
//	py <code>                    -- python alias
//	pi <code>                    -- python-interactive alias
//	python-interactive <code>    -- explicit form
//	!<cmd>                       -- bang shell
//	pipe <gdbcmd> | <shcmd>      -- pipe gdb output through shell
//
// Match the first command word, allowing optional leading whitespace.
// Word boundary + case-insensitive to catch `Shell`, `PYTHON`, etc.
var gdbExecPattern = regexp.MustCompile(
	`(?i)^\s*(?:shell|python|py|pi|python-interactive|pipe)\b` +
		`|` +
		`^\s*!`, // bang
)

// tarExecPattern catches tar's external-command side-channels. Matches
// the exec-bearing long options (with or without a trailing `=value`)
// and the short `-I` compress-program flag. `-F` is the volume-change
// script short form. Case-sensitive: tar options are lowercase except
// -I / -F which are uppercase by design.
var tarExecPattern = regexp.MustCompile(
	`--to-command\b` +
		`|--use-compress-program\b` +
		`|--checkpoint-action\b` +
		`|--rmt-command\b` +
		`|--info-script\b` +
		`|--new-volume-script\b` +
		`|^-I$|^-F$`,
)

// validateBinarySideChannels rejects argv patterns that would invoke
// shell or arbitrary code through allowlisted helper binaries. Called
// after the per-arg metachar check, before Execute resolves the binary.
//
// Returns nil if no side-channel patterns are detected. Returns a
// descriptive error (including which binary, which arg index, which
// pattern) when a rejection fires.
func validateBinarySideChannels(binary string, args []string) error {
	switch binary {
	case "awk", "gawk", "mawk", "nawk":
		for i, a := range args {
			if awkSystemPattern.MatchString(a) {
				return fmt.Errorf(
					"shell_exec: awk arg[%d] contains RCE side-channel "+
						"(system()/getline-pipe); refused as CRIT-1 mitigation",
					i)
			}
		}
	case "sed":
		// GNU sed supports `e <cmd>` and `s/.../.../e`. Both must be
		// rejected. Scan the args -- typically arg[0] is the script.
		for i, a := range args {
			if sedExecPattern.MatchString(a) {
				return fmt.Errorf(
					"shell_exec: sed arg[%d] contains RCE side-channel "+
						"(e command or s///e flag); refused as CRIT-1 mitigation",
					i)
			}
		}
	case "gdb":
		// gdb has many shell-escape paths: `-ex shell`, `-ex python`,
		// `-ex !`, `-ex pipe`. Also `-x script.gdb` / `--command=...`
		// can hide any of the above in a script file (not validated
		// here -- separate finding to gate `-x`/`--command` to a
		// vetted directory).
		for i, a := range args {
			if a == "-ex" || a == "--eval-command" {
				// Inspect the next arg.
				if i+1 < len(args) && gdbExecPattern.MatchString(args[i+1]) {
					return fmt.Errorf(
						"shell_exec: gdb -ex %q contains RCE side-channel "+
							"(shell/python/!/pipe); refused as CRIT-1 mitigation",
						args[i+1])
				}
			}
			// Also reject `-x <file>` and `--command=<file>` until we
			// have a script-allowlist. Operators can re-enable per-
			// engagement via a separate wrapper if needed.
			if a == "-x" || a == "--command" || strings.HasPrefix(a, "--command=") {
				return fmt.Errorf(
					"shell_exec: gdb script-file arg[%d] (%q) refused: gdb "+
						"scripts can embed shell/python escape; use -ex with "+
						"vetted commands instead (CRIT-1 mitigation)",
					i, a)
			}
		}
	case "find":
		// Not currently allowlisted but defensive: -exec runs arbitrary
		// commands; -execdir / -fprint / -fprintf likewise.
		for i, a := range args {
			if a == "-exec" || a == "-execdir" || a == "-fprint" || a == "-fprintf" || a == "-ok" {
				return fmt.Errorf(
					"shell_exec: find arg[%d] %q invokes external commands; "+
						"refused as CRIT-1 mitigation",
					i, a)
			}
		}
	case "tshark":
		// tshark -X lua_script:FILE runs arbitrary Lua; -X
		// stickytable / read_format can also load code. Live capture
		// (-i) is a network side-effect, not pcap analysis. Refuse
		// those; `tshark -r capture.pcap` analysis stays allowed.
		for i, a := range args {
			if strings.HasPrefix(a, "-X") && (strings.Contains(a, "lua_script") || strings.Contains(a, "stickytable")) {
				return fmt.Errorf(
					"shell_exec: tshark arg[%d] (%q) loads a Lua/extension script (RCE); "+
						"refused as CRIT-1 mitigation -- use `-r <pcap>` to analyze, not -X",
					i, a)
			}
			if a == "-X" && i+1 < len(args) && (strings.Contains(args[i+1], "lua_script") || strings.Contains(args[i+1], "stickytable")) {
				return fmt.Errorf(
					"shell_exec: tshark -X %q loads a Lua/extension script (RCE); refused (CRIT-1)",
					args[i+1])
			}
			if a == "-i" {
				return fmt.Errorf(
					"shell_exec: tshark arg[%d] -i is live capture (network side-effect); "+
						"refused -- use `-r <pcap>` to analyze a capture file (CRIT-1)",
					i)
			}
		}
	case "tcpdump":
		// tcpdump -z <cmd> runs a command on each rotated file (RCE);
		// -i is live capture. Reading a pcap is `-r file`.
		for i, a := range args {
			if a == "-z" {
				return fmt.Errorf(
					"shell_exec: tcpdump arg[%d] -z runs an external postrotate command (RCE); "+
						"refused as CRIT-1 mitigation",
					i)
			}
			if a == "-i" {
				return fmt.Errorf(
					"shell_exec: tcpdump arg[%d] -i is live capture (network side-effect); "+
						"refused -- use `-r <pcap>` (CRIT-1)",
					i)
			}
		}
	case "exiftool":
		// exiftool -config FILE evaluates embedded Perl; -p FMTFILE
		// with @ directives can shell out. Refuse those; plain
		// `exiftool file` metadata reads stay allowed.
		for i, a := range args {
			if a == "-config" {
				return fmt.Errorf(
					"shell_exec: exiftool arg[%d] -config loads a Perl config (RCE); "+
						"refused as CRIT-1 mitigation",
					i)
			}
		}
	case "tar":
		// tar (v0.7 archive allowlist addition) exposes several RCE
		// side-channels that run arbitrary programs:
		//   --to-command=CMD            -- pipe each extracted file to CMD
		//   --use-compress-program=PROG / -I PROG -- run PROG as (de)compressor
		//   --checkpoint-action=exec=CMD / =sh=... -- run CMD at checkpoints
		//   --rmt-command=CMD           -- remote-tape command
		//   --info-script=FILE / -F FILE / --new-volume-script=FILE
		//                               -- run script on volume change
		// Legitimate extraction (-x / -t / -z / -j / -J with -f) stays
		// allowed. Refuse the exec-bearing options regardless of position
		// or `=`-vs-space form.
		for i, a := range args {
			if tarExecPattern.MatchString(a) {
				return fmt.Errorf(
					"shell_exec: tar arg[%d] (%q) invokes external commands "+
						"(--to-command / --use-compress-program / -I / "+
						"--checkpoint-action / --rmt-command / volume script); "+
						"refused as CRIT-1 mitigation",
					i, a)
			}
		}
	}
	return nil
}
