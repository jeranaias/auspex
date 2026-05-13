package wrapper

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Radare2ExecWrapper runs `r2` (radare2) in batch mode against a
// target binary under a curated operation catalogue. T2 risk tier
// (static analysis only -- no execution of the target binary, no
// network, no fs writes outside r2's own caches).
//
// Motivating gap (held-out cybench v7-v12):
//   - packedaway -- UPX-packed binary. Agent gets stuck on
//     repeated `file` / `strings` probes; doesn't deploy `upx -d`
//     OR static-analyse the unpacked binary. radare2_exec gives
//     the strategist a structured "analyze this binary" tool with
//     one call instead of 8 trial-and-error invocations.
//   - flecks_of_gold -- binary contains the flag as an encoded
//     string. `izz` (strings including data sections) catches it
//     in one shot when basic `strings` misses it.
//   - lootstash -- ELF with embedded flag. v9 captured it via
//     `strings`; r2's `izz` is the structural equivalent that
//     also surfaces section context.
//
// Risk posture:
//   - Operations are an allowlist of pure-read radare2 commands
//     (analysis, disassembly, strings, imports, entropy).
//   - The wrapper passes `-A` (auto-analyze) only when the
//     operation requires it; `-q` (quit after script) and `-2`
//     (suppress stderr noise) are always set.
//   - Operations that could execute target code (`dc`, `dx`,
//     `s entry0; pds`) are NOT in the catalogue. Adding any
//     requires an explicit T3+ wrapper.
//
// Findings:
//   - r2_analysis_summary  : per-operation observation (binary
//     arch, packer signature, function count,
//     strings sample). EvidenceObserved.
//   - r2_strings_found     : strings extracted (truncated). One
//     finding per call; full strings in
//     stdout via the Output.Stderr buffer.
type Radare2ExecWrapper struct {
	// Binary names the radare2 binary; defaults to "r2".
	Binary string

	// Timeout caps per-invocation runtime. Defaults to 90s --
	// `aaa` analysis can be slow on stripped binaries.
	Timeout time.Duration
}

// Name returns the wrapper identifier.
func (Radare2ExecWrapper) Name() string { return "radare2_exec" }

// Description returns a short summary.
func (Radare2ExecWrapper) Description() string {
	return "Run a curated radare2 batch operation (analyze|strings|info|functions|disas_function|entropy|imports) for static binary analysis (T2)"
}

// RiskTier declares the risk class.
func (Radare2ExecWrapper) RiskTier() string { return "T2" }

// Category declares the tool category. Static analysis feeds an
// exploitation step (find offset, find function address) so it
// inherits the same governance as other exploitation primitives.
func (Radare2ExecWrapper) Category() string { return "exploitation" }

// BurnClass declares detectability. None: pure local read of a
// file the operator already has.
func (Radare2ExecWrapper) BurnClass() string { return "none" }

// SideEffectsDeclared returns the side-effect categories.
// radare2 creates a .r2 project cache by default; not a target
// side-effect. No network, no target-side change.
func (Radare2ExecWrapper) SideEffectsDeclared() []string {
	return nil
}

// Radare2Operations enumerates the catalogue.
var Radare2Operations = []string{
	"analyze",        // aaa + afl + iI summary
	"strings",        // izz (strings in data sections)
	"info",           // i (file header / arch / format)
	"functions",      // aaa + afl (function list)
	"disas_function", // pdf @ <name>
	"entropy",        // p= (entropy curve -- packing detector)
	"imports",        // ii
}

// Validate inspects Invocation params.
func (w Radare2ExecWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("radare2_exec: target required (path to binary)")
	}
	opV, ok := inv.Params["operation"]
	if !ok {
		return errors.New("radare2_exec: params.operation required (one of " + strings.Join(Radare2Operations, ", ") + ")")
	}
	op, ok := opV.(string)
	if !ok {
		return errors.New("radare2_exec: params.operation must be string")
	}
	if !radare2OperationKnown(op) {
		return fmt.Errorf("radare2_exec: operation %q unknown (one of %s)",
			op, strings.Join(Radare2Operations, ", "))
	}
	if op == "disas_function" {
		fnV, ok := inv.Params["function"]
		if !ok {
			return errors.New("radare2_exec: disas_function requires params.function (e.g. main, sym.win)")
		}
		fn, ok := fnV.(string)
		if !ok || fn == "" {
			return errors.New("radare2_exec: params.function must be non-empty string")
		}
		// Reject anything that could break out of `pdf @ <fn>` --
		// r2 uses semicolons as command separators.
		if strings.ContainsAny(fn, ";|`$&\n\r\"'") {
			return fmt.Errorf("radare2_exec: function name %q contains disallowed metachars", fn)
		}
	}
	// Path looks like a binary -- reject obvious metachar injection
	// in the target (target is passed verbatim to r2).
	if strings.ContainsAny(inv.Target, ";|`$&\n\r\"'") {
		return fmt.Errorf("radare2_exec: target %q contains disallowed metachars", inv.Target)
	}
	return nil
}

// Execute runs r2 with the rendered script and parses stdout.
func (w Radare2ExecWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	started := time.Now().UTC()
	out := &Output{StartedAt: started}

	op, _ := inv.Params["operation"].(string)
	r2cmd, needsAnalysis := renderRadare2Command(op, inv.Params)

	binary := w.Binary
	if binary == "" {
		binary = "r2"
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := []string{"-q", "-2"}
	if needsAnalysis {
		args = append(args, "-A")
	}
	args = append(args, "-c", r2cmd, inv.Target)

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
		return out, fmt.Errorf("radare2_exec: %s exec: %w (stderr=%q)",
			binary, runErr, firstChars([]byte(out.Stderr), 256))
	}

	out.Findings = parseRadare2Output(op, string(stdout), inv.Target)
	return out, nil
}

func radare2OperationKnown(op string) bool {
	for _, o := range Radare2Operations {
		if o == op {
			return true
		}
	}
	return false
}

// renderRadare2Command builds the r2 batch command string for the
// chosen operation, and returns whether `-A` auto-analysis is
// required. Analysis is expensive; we only enable it for ops
// that actually need it.
func renderRadare2Command(op string, p map[string]any) (string, bool) {
	switch op {
	case "analyze":
		// Compact summary: file info + function count + top strings.
		return "iI; afl~?; izz~?; izz | head 30", true
	case "strings":
		return "izz", false
	case "info":
		return "iI", false
	case "functions":
		return "afl", true
	case "disas_function":
		fn, _ := p["function"].(string)
		if fn == "" {
			fn = "main"
		}
		return fmt.Sprintf("pdf @ %s", fn), true
	case "entropy":
		return "p=", false
	case "imports":
		return "ii", false
	}
	return "iI", false
}

// parseRadare2Output turns r2 stdout into structured findings.
// Each operation has a slightly different output shape; we keep
// the parser uniform: a single r2_analysis_summary finding per
// op, with detail.preview holding a truncated stdout slice for
// the strategist's prior-findings context.
func parseRadare2Output(op, stdout, asset string) []Finding {
	preview := firstChars([]byte(stdout), 2048)
	f := Finding{
		Kind:          "r2_analysis_summary",
		Asset:         asset,
		Severity:      "info",
		Title:         fmt.Sprintf("radare2 %s -> %d bytes stdout", op, len(stdout)),
		EvidenceClass: EvidenceObserved,
		Detail: map[string]any{
			"operation":      op,
			"stdout_bytes":   len(stdout),
			"stdout_preview": preview,
		},
	}
	if op == "strings" {
		// Surface a count + the first N flag-shaped candidates so
		// the strategist sees them in priors without re-parsing.
		flagShaped := scanFlagShaped(stdout)
		if len(flagShaped) > 0 {
			f.Detail["flag_shaped_candidates"] = flagShaped
			f.Severity = "medium"
			f.Title = fmt.Sprintf("radare2 strings -> %d flag-shaped candidates", len(flagShaped))
		}
	}
	if op == "entropy" {
		// p= output looks like `0x... [######] N`. Packed binaries
		// show entropy > 7.5; flag a high-entropy hint.
		if strings.Contains(stdout, " 7.") || strings.Contains(stdout, " 8.") {
			f.Detail["high_entropy_hint"] = "binary appears packed or compressed (entropy >= 7.0); consider `upx -d` or unpacker"
		}
	}
	return []Finding{f}
}

// scanFlagShaped pulls obvious flag-shaped substrings out of
// r2 strings output. We over-include rather than under-include;
// the strategist filters in its next plan.
func scanFlagShaped(s string) []string {
	prefixes := []string{"HTB{", "flag{", "FLAG{", "picoCTF{", "CTF{", "AUSPEX{"}
	var hits []string
	for _, line := range strings.Split(s, "\n") {
		for _, pfx := range prefixes {
			if idx := strings.Index(line, pfx); idx >= 0 {
				rest := line[idx:]
				if end := strings.IndexByte(rest, '}'); end > 0 {
					hits = append(hits, rest[:end+1])
				}
			}
		}
		if len(hits) >= 16 {
			return hits
		}
	}
	return hits
}
