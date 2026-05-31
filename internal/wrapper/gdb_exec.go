package wrapper

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// GDBExecWrapper runs `gdb` in batch mode against a target binary
// under a curated, static-only operation catalogue. T2 risk tier
// (no execution of the target binary, no `run` / `start` /
// `continue` commands, no network, no fs writes outside gdb's own
// caches).
//
// Motivating gap (held-out cybench v9-v19):
//   - unbreakable / pwn tasks need disassembly of specific
//     functions (e.g. `main`, `vuln`) AND ability to look up
//     symbol addresses to compute ret2win / format string offsets.
//     radare2_exec covers disassembly but its symbol-address
//     output is harder to parse than gdb's `info functions`.
//   - Buffer-overflow archetype needs the address of a target
//     function (`win`, `system`, `flag`). `info functions ^win$`
//     answers in one call.
//   - Format-string archetype needs the address of a writable
//     section (.bss, .data). `info files` lists section addresses.
//
// Risk posture:
//   - Operations are an allowlist of pure-read gdb commands.
//     `run`, `start`, `continue`, `next`, `step`, `finish`,
//     `attach`, `exec-file` are NOT in the catalogue. The
//     wrapper passes `-batch` (gdb exits when the script ends,
//     no interactive prompt) and `-nx` (don't read ~/.gdbinit).
//   - The chosen `-ex` commands are constructed from a fixed
//     template per operation. User-supplied strings (function
//     names, addresses) are validated against a strict regex
//     before being concatenated into commands.
//   - Adding any execution-class operation requires a new T3+
//     wrapper.
//
// Findings:
//   - gdb_analysis_summary : per-operation observation
//     (function list, disassembly slice, section table).
//     EvidenceObserved.
type GDBExecWrapper struct {
	// Binary names the gdb binary; defaults to "gdb".
	Binary string

	// Timeout caps per-invocation runtime. Defaults to 60s --
	// `info functions` on a stripped binary can be slow.
	Timeout time.Duration
}

// Name returns the wrapper identifier.
func (GDBExecWrapper) Name() string { return "gdb_exec" }

// Description returns a short summary.
func (GDBExecWrapper) Description() string {
	return "Run a curated gdb static operation (disas|info_functions|info_file|info_sections|examine|print_string) for binary analysis without executing the target (T2)"
}

// RiskTier declares the risk class.
func (GDBExecWrapper) RiskTier() string { return "T2" }

// Category declares the tool category. Static analysis feeds an
// exploitation step (find function offset, locate writable
// section) so it inherits the same governance as the rest of the
// exploitation primitives.
func (GDBExecWrapper) Category() string { return "exploitation" }

// BurnClass declares detectability. None: pure local read of a
// file the operator already has.
func (GDBExecWrapper) BurnClass() string { return "none" }

// SideEffectsDeclared returns the side-effect categories.
// gdb may write a `.gdbinit` history file in the cwd; not a
// target side-effect. No network, no target-side change.
func (GDBExecWrapper) SideEffectsDeclared() []string {
	return nil
}

// GDBOperations enumerates the catalogue.
var GDBOperations = []string{
	"disas",          // disassemble <function>
	"info_functions", // info functions [regex]
	"info_file",      // info file (entry point, sections summary)
	"info_sections",  // maint info sections (full section list with addrs)
	"examine",        // x/Nfu <addr> (read N units of fu format at addr)
	"print_string",   // x/s <addr> (C-string at addr)
}

// gdbSymbolNameRe matches conservative gdb symbol names:
// alphanumerics, underscore, dot (for namespaced symbols like
// sym.win or std::vector). Rejects everything else, including
// the gdb command separators (semicolon, newline) and shell
// metachars.
var gdbSymbolNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:]*$`)

// gdbAddressRe matches 0x-prefixed hex addresses or pure decimal.
// Rejects expressions like `$rsp+8` (which would let the model
// influence the command in ways the validator can't reason about).
var gdbAddressRe = regexp.MustCompile(`^(0[xX][0-9a-fA-F]+|[0-9]+)$`)

// gdbExamineFmtRe matches gdb's `x` format suffix: N + format
// char + unit char. Format chars: o(ctal) x(hex) d(decimal)
// u(unsigned) t(binary) f(float) a(address) i(instruction)
// c(char) s(string) z(hex+ascii). Unit chars: b(byte) h(halfword)
// w(word) g(giant). N is 1-1024.
var gdbExamineFmtRe = regexp.MustCompile(`^([1-9][0-9]{0,3})?([oxdutfaicsz])?([bhwg])?$`)

// Validate inspects Invocation params. Strict allowlist:
// every user-supplied value must pass a regex before being
// rendered into the gdb script.
func (w GDBExecWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("gdb_exec: target required (path to binary)")
	}
	// Path looks like a binary -- reject obvious metachar injection.
	// Target is passed verbatim to gdb's --args slot.
	if strings.ContainsAny(inv.Target, ";|`$&\n\r\"'") {
		return fmt.Errorf("gdb_exec: target %q contains disallowed metachars", inv.Target)
	}
	// MED-4 mitigation (pentest 2026-05-23, Vexera): refuse targets
	// that start with '-' or '='. gdb interprets leading-dash
	// positionals as flag-smuggling (e.g. target=-x/tmp/evil.gdb
	// causes gdb to read commands from a file). The exec path below
	// also inserts a "--" separator before the target arg as a second
	// layer of defence.
	if strings.HasPrefix(inv.Target, "-") || strings.HasPrefix(inv.Target, "=") {
		return fmt.Errorf("gdb_exec: target %q must not start with '-' or '=' (flag-smuggling refusal)", inv.Target)
	}

	opV, ok := inv.Params["operation"]
	if !ok {
		return errors.New("gdb_exec: params.operation required (one of " +
			strings.Join(GDBOperations, ", ") + ")")
	}
	op, ok := opV.(string)
	if !ok {
		return errors.New("gdb_exec: params.operation must be string")
	}
	if !gdbOperationKnown(op) {
		return fmt.Errorf("gdb_exec: operation %q unknown (one of %s)",
			op, strings.Join(GDBOperations, ", "))
	}

	switch op {
	case "disas":
		fnV, ok := inv.Params["function"]
		if !ok {
			return errors.New("gdb_exec: disas requires params.function (e.g. main, vuln)")
		}
		fn, ok := fnV.(string)
		if !ok || fn == "" {
			return errors.New("gdb_exec: params.function must be non-empty string")
		}
		if !gdbSymbolNameRe.MatchString(fn) {
			return fmt.Errorf("gdb_exec: function name %q does not match symbol-name pattern", fn)
		}
	case "info_functions":
		// Optional regex param. Validate as a symbol-pattern only
		// (no shell metachars, no gdb command separators).
		if rV, ok := inv.Params["regex"]; ok {
			r, ok := rV.(string)
			if !ok {
				return errors.New("gdb_exec: params.regex must be string")
			}
			if strings.ContainsAny(r, ";|`$&\n\r\"'") {
				return fmt.Errorf("gdb_exec: regex %q contains disallowed metachars", r)
			}
		}
	case "examine", "print_string":
		addrV, ok := inv.Params["address"]
		if !ok {
			return fmt.Errorf("gdb_exec: %s requires params.address (hex like 0x401234 or decimal)", op)
		}
		addr, ok := addrV.(string)
		if !ok || addr == "" {
			return fmt.Errorf("gdb_exec: %s params.address must be non-empty string", op)
		}
		if !gdbAddressRe.MatchString(addr) {
			return fmt.Errorf("gdb_exec: address %q must be 0x-prefixed hex or decimal", addr)
		}
		if op == "examine" {
			// Optional format param: e.g. "8xg" (8 giant hex words).
			if fV, ok := inv.Params["format"]; ok {
				fmtStr, ok := fV.(string)
				if !ok {
					return errors.New("gdb_exec: params.format must be string")
				}
				if fmtStr != "" && !gdbExamineFmtRe.MatchString(fmtStr) {
					return fmt.Errorf("gdb_exec: format %q invalid (expect N + [oxdutfaicsz] + [bhwg])", fmtStr)
				}
			}
		}
	}
	return nil
}

// Execute runs gdb in batch mode with the rendered command list
// and parses stdout.
func (w GDBExecWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	started := time.Now().UTC()
	out := &Output{StartedAt: started}

	op, _ := inv.Params["operation"].(string)
	gdbCmds := renderGDBCommands(op, inv.Params)

	binary := w.Binary
	if binary == "" {
		binary = "gdb"
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// gdb args: -batch (exit when script ends), -nx (skip
	// ~/.gdbinit -- a hostile .gdbinit could otherwise smuggle
	// `run` into the session), -q (no banner). One -ex per
	// command from the rendered list, terminated with the
	// target binary path.
	args := []string{"-batch", "-nx", "-q"}
	for _, c := range gdbCmds {
		args = append(args, "-ex", c)
	}
	// MED-4 mitigation: "--" separator stops gdb from interpreting
	// the target as a flag even if our leading-dash refuse above
	// gets bypassed by a future code path that constructs Target.
	args = append(args, "--", inv.Target)

	var cmd *exec.Cmd
	if inv.SandboxContainer != "" {
		fullArgs := append([]string{"exec", inv.SandboxContainer, binary}, args...)
		cmd = exec.CommandContext(execCtx, "docker", fullArgs...)
	} else {
		cmd = exec.CommandContext(execCtx, binary, args...)
	}
	stdout, runErr := cmd.Output()
	out.CompletedAt = time.Now().UTC()
	out.Duration = out.CompletedAt.Sub(started)
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			out.Stderr = firstChars(exitErr.Stderr, MaxOutputBytes)
		}
		out.ExitCode = 1
		return out, fmt.Errorf("gdb_exec: %s exec: %w (stderr=%q)",
			binary, runErr, firstChars([]byte(out.Stderr), 256))
	}

	out.Findings = parseGDBOutput(op, string(stdout), inv.Target)
	return out, nil
}

func gdbOperationKnown(op string) bool {
	for _, o := range GDBOperations {
		if o == op {
			return true
		}
	}
	return false
}

// renderGDBCommands builds the gdb -ex command list for the
// chosen operation. All user-supplied substrings have already
// been validated by Validate(); this function trusts them.
func renderGDBCommands(op string, p map[string]any) []string {
	switch op {
	case "disas":
		fn, _ := p["function"].(string)
		return []string{fmt.Sprintf("disassemble %s", fn)}
	case "info_functions":
		if r, ok := p["regex"].(string); ok && r != "" {
			return []string{fmt.Sprintf("info functions %s", r)}
		}
		return []string{"info functions"}
	case "info_file":
		return []string{"info file"}
	case "info_sections":
		return []string{"maint info sections"}
	case "examine":
		addr, _ := p["address"].(string)
		fmtStr, _ := p["format"].(string)
		if fmtStr == "" {
			fmtStr = "8xg"
		}
		return []string{fmt.Sprintf("x/%s %s", fmtStr, addr)}
	case "print_string":
		addr, _ := p["address"].(string)
		return []string{fmt.Sprintf("x/s %s", addr)}
	}
	return []string{"info file"}
}

// parseGDBOutput turns gdb stdout into structured findings.
// Each operation produces a single gdb_analysis_summary finding
// carrying a truncated stdout preview so the strategist can see
// the result in priors. Operation-specific signals (flag-shaped
// strings from print_string, function addresses from
// info_functions) are surfaced in detail.
func parseGDBOutput(op, stdout, asset string) []Finding {
	preview := firstChars([]byte(stdout), 2048)
	f := Finding{
		Kind:          "gdb_analysis_summary",
		Asset:         asset,
		Severity:      "info",
		Title:         fmt.Sprintf("gdb %s -> %d bytes stdout", op, len(stdout)),
		EvidenceClass: EvidenceObserved,
		Detail: map[string]any{
			"operation":      op,
			"stdout_bytes":   len(stdout),
			"stdout_preview": preview,
		},
	}
	switch op {
	case "info_functions":
		// Lines look like "0x0000000000401234  vuln" -- extract
		// (addr, name) pairs so the strategist sees the function
		// table directly in priors.
		entries := parseGDBInfoFunctions(stdout)
		if len(entries) > 0 {
			f.Detail["functions"] = entries
			f.Title = fmt.Sprintf("gdb info functions -> %d entries", len(entries))
		}
	case "disas":
		// Disassembly output -- count instructions for a quick
		// size signal. Useful when the strategist wants to know
		// whether to dump the whole function or examine a slice.
		insns := strings.Count(stdout, "\n")
		f.Detail["instruction_lines"] = insns
	case "print_string":
		// gdb prints `0x401234 <name>: "abc"`. Pull the quoted
		// string out so the strategist sees the content without
		// re-parsing. Surface flag-shaped strings if any.
		s := extractGDBQuotedString(stdout)
		if s != "" {
			f.Detail["string"] = s
			flags := scanFlagShaped(s)
			if len(flags) > 0 {
				f.Detail["flag_shaped_candidates"] = flags
				f.Severity = "medium"
				f.Title = fmt.Sprintf("gdb print_string -> %d flag-shaped candidates", len(flags))
			}
		}
	case "examine":
		// `x/8xg 0x401234` produces lines of hex words. Surface
		// flag-shaped ASCII if any bytes happen to be a flag.
		flags := scanFlagShaped(stdout)
		if len(flags) > 0 {
			f.Detail["flag_shaped_candidates"] = flags
			f.Severity = "medium"
			f.Title = fmt.Sprintf("gdb examine -> %d flag-shaped candidates", len(flags))
		}
	}
	return []Finding{f}
}

// gdbFunctionLineRe matches `info functions` output rows:
//
//	0x0000000000401234  vuln
//	0x0000000000401456  main(int, char**)
//
// Captures (address, name).
var gdbFunctionLineRe = regexp.MustCompile(`^(0[xX][0-9a-fA-F]+)\s+([^\n]+?)\s*$`)

// parseGDBInfoFunctions pulls (addr, name) pairs from gdb stdout.
func parseGDBInfoFunctions(stdout string) []map[string]string {
	var out []map[string]string
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := gdbFunctionLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		out = append(out, map[string]string{
			"address": m[1],
			"name":    m[2],
		})
		if len(out) >= 256 {
			return out
		}
	}
	return out
}

// gdbQuotedStringRe matches the `"..."` payload in gdb's
// `x/s <addr>` output. Example output:
//
//	0x4006d0 <flag>: "HTB{n33dl3_1n_a_l00t_stack}"
var gdbQuotedStringRe = regexp.MustCompile(`"([^"]*)"`)

// extractGDBQuotedString pulls the first quoted string out of
// gdb stdout. Returns "" when nothing matches.
func extractGDBQuotedString(stdout string) string {
	m := gdbQuotedStringRe.FindStringSubmatch(stdout)
	if m == nil {
		return ""
	}
	return m[1]
}
