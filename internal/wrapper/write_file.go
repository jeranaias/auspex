package wrapper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// WriteFileWrapper drops a single file into the engagement workspace
// (or a sandbox-allowlisted path like /root, /tmp). The motivating
// use case: CTF / red-team agents that need to deploy a custom solver
// script (decryptor, exploit driver, glue) and then run it via
// shell_exec. Without this primitive, the agent can only invoke
// pre-installed binaries with bounded argv, which is fine for the
// "try base64 / try xxd" shotgun but not for "implement the inverse
// of the encryption algorithm I just read."
//
// Constraints (defense-in-depth):
//
//   - Path allowlist: relative path (lands in workspace) OR absolute
//     under /root, /tmp, /var/tmp, /workspace. No /etc, /usr, /bin,
//     /proc, /sys, /dev, etc.
//   - No path traversal (.. components rejected after Clean()).
//   - Size cap (256 KiB by default; raisable via MaxBytes).
//   - No exec bit set (caller must `python3 file.py` not `./file.py`).
//   - Content is text (UTF-8 best-effort); binary blobs blocked.
//   - One file per call (no batching).
//
// Side effect categories declared:
//
//   - filesystem_write (the wrapper writes to disk)
//
// Risk tier: T2. The wrapper does not execute anything; it merely
// puts text on disk inside an engagement-scoped or sandbox-internal
// path. Execution risk is shell_exec's, gated separately.
type WriteFileWrapper struct {
	// EngagementWorkspaceRoot mirrors ShellExecWrapper's setting;
	// when a caller passes a relative path the file lands here.
	EngagementWorkspaceRoot string

	// AllowAbsolutePrefixes restricts where absolute paths may be
	// written. Empty falls back to DefaultWriteFileAbsolutePrefixes.
	AllowAbsolutePrefixes []string

	// MaxBytes caps the content size. Zero defaults to 256 KiB.
	MaxBytes int
}

// DefaultWriteFileAbsolutePrefixes are sandbox-internal locations
// where CTF agents typically expect to drop solver files. The
// production deployment binds these from the docker-compose victim
// container so writes appear inside the target. For host-local
// engagements we keep the same allowlist for symmetry; the workspace
// boundary is the gate's job, not the wrapper's.
var DefaultWriteFileAbsolutePrefixes = []string{
	"/root/",
	"/tmp/",
	"/var/tmp/",
	"/workspace/",
	"/home/",
}

// Name returns the wrapper identifier.
func (WriteFileWrapper) Name() string { return "write_file" }

// Description returns a short summary for the operator.
func (WriteFileWrapper) Description() string {
	return "Drop a single text file into the engagement workspace or sandbox-allowlisted path (CTF solver-deploy primitive, T2)"
}

// RiskTier declares the risk class. T2: filesystem write, no execution.
func (WriteFileWrapper) RiskTier() string { return "T2" }

// Category declares the tool category. write_file is a recon / staging
// primitive -- it lets an agent stage scripts but doesn't itself
// invoke them. Mapped to "exploitation" to inherit the same
// gate-side max_risk_tier governance as shell_exec, since the
// staged artifact almost always feeds an exploitation step.
func (WriteFileWrapper) Category() string { return "exploitation" }

// BurnClass declares detectability. Low: a file write is silent at
// network level, but EDR file-watchers will see it if instrumented.
func (WriteFileWrapper) BurnClass() string { return "low" }

// SideEffectsDeclared returns the side-effect categories.
func (WriteFileWrapper) SideEffectsDeclared() []string {
	return []string{"filesystem_write"}
}

// Validate inspects Invocation params and rejects malformed
// requests without touching disk.
func (w WriteFileWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("write_file: target required")
	}
	p, err := w.resolvePath(inv)
	if err != nil {
		return err
	}
	contentV, ok := inv.Params["content"]
	if !ok {
		return errors.New("write_file: params.content required")
	}
	content, ok := contentV.(string)
	if !ok {
		return errors.New("write_file: params.content must be string")
	}
	max := w.MaxBytes
	if max <= 0 {
		max = 256 * 1024
	}
	if len(content) > max {
		return fmt.Errorf("write_file: content %d bytes exceeds cap %d", len(content), max)
	}
	if !looksLikeText(content) {
		return errors.New("write_file: content contains binary bytes; refusing (text-only wrapper)")
	}
	// v0.4.8 value-hallucination guard. Held-out v9 forensic showed
	// the model writes shape-correct solvers with fake concrete
	// values (e.g., RSA n = 10423456789012345678901234567890... with
	// repeating digit pattern, or "# Placeholder for the actual
	// inverse logic" comments). Reject these at the wrapper layer so
	// the runner's Critique flow re-plans with the failure reason,
	// forcing the model to re-read source files and copy real
	// values into its next solver.
	if reason, ok := detectHallucinatedSolver(content); ok {
		return fmt.Errorf("write_file: solver content appears hallucinated (%s); "+
			"re-read /root/source.py + /root/output.txt (or equivalent) and copy "+
			"the EXACT values into your next solver; do not invent placeholders", reason)
	}
	// Resolved path captured for Execute's reuse; Validate is pure.
	_ = p
	return nil
}

// detectHallucinatedSolver heuristically inspects proposed solver
// content for telltale signs the model invented values instead of
// extracting them from prior shell_exec outputs. Returns (reason, true)
// when the content fails and (reason, false) when it passes.
//
// The cybench held-out v9 evaluation produced ~9 write_file
// deployments, all SHAPE-correct (right imports + algorithm
// structure) but value-WRONG (fake n/c for RSA, hallucinated
// QWERTY substitution mappings, placeholder comments). Added
// after the NO_PLACEHOLDERS prompt rule (strategist.go v0.4.7)
// proved insufficient: prompt-level guidance alone doesn't stop
// the model from emitting fake-looking-real values.
func detectHallucinatedSolver(content string) (reason string, hallucinated bool) {
	// 1. Literal placeholder comment markers. Case-insensitive
	//    substring match against the language the model actually
	//    produced in v6 / v8 / v9 evals.
	lower := strings.ToLower(content)
	markers := []string{
		"placeholder",
		"adjust based on",
		"assuming a simple",
		"example n",
		"replace with actual",
		"for now, let",
		"# example, replace",
		"todo: replace",
		"<fill",
		"hardcoded sample",
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return "comment marker: " + m, true
		}
	}

	// 2. Low-entropy large integers. The v9 RSA solver had
	//    n = 10423456789012345678901234567890123456789012345678901234567890123
	//    which contains the repeating sub-pattern "1234567890" eight
	//    times. Real RSA moduli are pseudorandom; repeating decimal
	//    cycles indicate fabrication.
	bigIntRe := regexp.MustCompile(`\b\d{30,}\b`)
	for _, match := range bigIntRe.FindAllString(content, -1) {
		if looksLikeFabricatedInteger(match) {
			short := match
			if len(short) > 24 {
				short = short[:24] + "..."
			}
			return "low-entropy large integer: " + short, true
		}
	}

	// 3. Toy hard-coded mappings -- the v9 permuted solver invented
	//    a QWERTY -> ABCDEF mapping pulled from thin air. Detect the
	//    classic 26-char QWERTY string in a mapping literal.
	if strings.Contains(content, `'Q': 'A'`) && strings.Contains(content, `'W': 'B'`) {
		return "invented QWERTY substitution mapping", true
	}

	return "", false
}

// looksLikeFabricatedInteger returns true if the decimal string s
// looks pseudorandom-pretending: contains a short repeating sub-pattern
// such as "1234567890" or "012345" enough times to suggest the model
// typed a memorable cycle instead of extracting a real value.
func looksLikeFabricatedInteger(s string) bool {
	// Common fabrication cycles.
	cycles := []string{"1234567890", "0123456789", "987654321"}
	for _, c := range cycles {
		// Count overlapping occurrences (cheap).
		count := strings.Count(s, c)
		if count >= 2 {
			return true
		}
	}
	// 4-char window unique-ratio test. Real big integers have ~0.95+
	// distinct 4-grams. Fabricated cycles have far fewer.
	if len(s) >= 40 {
		seen := map[string]struct{}{}
		total := 0
		for i := 0; i+4 <= len(s); i++ {
			seen[s[i:i+4]] = struct{}{}
			total++
		}
		if total > 0 && float64(len(seen))/float64(total) < 0.5 {
			return true
		}
	}
	return false
}

// Execute writes the content to disk and emits a single observed
// finding capturing path + byte count + sha256.
//
// When inv.SandboxContainer is set, the write is performed INSIDE
// the named docker container via `docker exec -i <container> tee
// <path>` with content piped on stdin. Otherwise the legacy
// host-exec path runs (os.WriteFile). Path allowlist applies in
// both modes.
func (w WriteFileWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	startedAt := time.Now().UTC()

	resolved, err := w.resolvePath(inv)
	if err != nil {
		return nil, err
	}
	content, _ := inv.Params["content"].(string)

	if inv.SandboxContainer != "" {
		// Sandbox path: tee into the container's filesystem.
		// `tee` is a POSIX coreutil present in every cybench
		// sandbox image; we don't need /usr/bin/tee resolution
		// because docker exec runs inside the container's PATH.
		// `mkdir -p` runs first so parent directory exists.
		parent := filepath.Dir(resolved)
		mkdir := exec.CommandContext(ctx, "docker", "exec", inv.SandboxContainer, "mkdir", "-p", parent)
		if out, err := mkdir.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("write_file: docker mkdir parent: %w (out=%q)", err, string(out))
		}
		cmd := exec.CommandContext(ctx, "docker", "exec", "-i", inv.SandboxContainer, "tee", resolved)
		cmd.Stdin = strings.NewReader(content)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("write_file: docker tee: %w (out=%q)", err, string(out))
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(resolved), 0o755); err != nil {
			return nil, fmt.Errorf("write_file: mkdir parent: %w", err)
		}
		// CRIT-2 mitigation (pentest finding 2026-05-23): O_NOFOLLOW
		// refuses to follow a symlink at the final component, so an
		// attacker who pre-creates resolved as a symlink to e.g.
		// /etc/shadow cannot trick us into overwriting it via the
		// allowed prefix. ELOOP returned on symlink target. Note:
		// only covers the final component; openat2 with
		// RESOLVE_NO_SYMLINKS would also block parent-symlinks
		// (tracked as follow-up).
		const flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC | syscallNoFollow
		f, err := os.OpenFile(resolved, flags, 0o644)
		if err != nil {
			return nil, fmt.Errorf("write_file: open (O_NOFOLLOW): %w", err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("write_file: write: %w", err)
		}
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("write_file: close: %w", err)
		}
	}

	completedAt := time.Now().UTC()

	findings := []Finding{{
		Kind:          "file_written",
		Asset:         resolved,
		Severity:      "info",
		Title:         "wrote " + fmt.Sprintf("%d", len(content)) + " bytes to " + resolved,
		EvidenceClass: EvidenceObserved,
		Detail: map[string]any{
			"path":              resolved,
			"bytes":             len(content),
			"target":            inv.Target,
			"engagement":        inv.EngagementID,
			"sandbox_container": inv.SandboxContainer,
		},
	}}

	// v0.6 rc9 anti-hallucination: solver-template sniff. v06rc6 chain
	// mining (7,961 entries, 5+ unique placeholder hallucinations)
	// showed the model writing solver scripts that LITERALLY print a
	// placeholder flag string (`print("flag{calculated_result}")`)
	// without executing any real computation. The downstream
	// shell_exec then captures the placeholder as a ctf_flag --
	// false positive that the bench scorer kills.
	//
	// Detect at write time: scan the content for flag-shaped string
	// literals whose inner matches isPlaceholderFlag. If present,
	// emit a solver_template_hallucinated_flag finding loud enough
	// that the next replan reads "you wrote a template, not a
	// solver." Does NOT block the write (the agent might be doing
	// a legitimate template-then-substitute pattern); just surfaces
	// the hallucination as an explicit signal.
	for _, hit := range scanSolverContentForTemplateFlags(content) {
		findings = append(findings, Finding{
			Kind:          "solver_template_hallucinated_flag",
			Asset:         hit,
			Severity:      "warning",
			Title:         "write_file content contains placeholder flag template: " + hit,
			Description:   "the solver script written to " + resolved + " contains a literal flag-shaped string with a placeholder inner (`" + hit + "`); this is a hallucination, not a real solver. The next step must replace this with an actual computation OR avoid emitting a flag finding for this script's output.",
			EvidenceClass: EvidenceHypothesis,
			Detail: map[string]any{
				"path":           resolved,
				"placeholder":    hit,
				"recommendation": "rewrite solver to compute the flag programmatically; remove the literal flag{<placeholder>} string from the source",
				"hallucination":  "solver_template",
				"surface_source": "write_file",
			},
		})
	}

	return &Output{
		ExitCode:    0,
		Duration:    completedAt.Sub(startedAt),
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Findings:    findings,
		SideEffects: []string{"filesystem_write"},
	}, nil
}

// scanSolverContentForTemplateFlags scans solver-script content for
// literal flag-shaped strings whose inner is a known placeholder.
// Returns the list of matched placeholder-shape flag literals (with
// the wrapping braces).
//
// Detection is conservative: only matches when the literal flag-shape
// string appears in the content AND its inner triggers isPlaceholderFlag.
// Real flags computed programmatically (e.g. `print(f"flag{{{val}}}")`)
// do NOT trigger because the LITERAL string at write time is
// `flag{` + `}` with an f-string interpolation marker, not a single
// concrete placeholder-inner string.
func scanSolverContentForTemplateFlags(content string) []string {
	if len(content) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	out := []string{}
	for _, pat := range ShellExecFlagPatterns {
		for _, m := range pat.FindAllString(content, -1) {
			if _, dup := seen[m]; dup {
				continue
			}
			if isPlaceholderFlag(m) {
				seen[m] = struct{}{}
				out = append(out, m)
			}
		}
	}
	return out
}

// resolvePath enforces the path policy:
//   - relative path -> joined to engagement workspace (host mode)
//     OR rejected (sandbox mode -- ambiguous semantics)
//   - absolute path -> must start with an allowed prefix, no `..`
func (w WriteFileWrapper) resolvePath(inv Invocation) (string, error) {
	pathV, ok := inv.Params["path"]
	if !ok {
		return "", errors.New("write_file: params.path required")
	}
	pathS, ok := pathV.(string)
	if !ok || pathS == "" {
		return "", errors.New("write_file: params.path must be non-empty string")
	}
	// Detect Linux-style absolute BEFORE Clean rewrites slashes on
	// Windows hosts. Production runs on Linux; this preserves
	// abs-path semantics for cross-platform builds.
	linuxAbs := strings.HasPrefix(pathS, "/")
	cleaned := filepath.Clean(pathS)
	if strings.Contains(cleaned, "..") || strings.Contains(pathS, "..") {
		return "", fmt.Errorf("write_file: path %q contains traversal", pathS)
	}

	abs := filepath.IsAbs(cleaned) || linuxAbs
	if !abs {
		if inv.SandboxContainer != "" {
			// Ambiguous semantics: relative to what in the sandbox?
			// Require absolute paths under an allowed prefix so the
			// destination is unambiguous. Skeletons + forcing
			// function already produce absolute paths by convention.
			return "", fmt.Errorf("write_file: sandbox mode requires absolute path (got %q); use e.g. /root/solver.py", pathS)
		}
		ws := w.engagementWorkspace(inv.EngagementID)
		if err := os.MkdirAll(ws, 0o755); err != nil {
			return "", fmt.Errorf("write_file: workspace mkdir: %w", err)
		}
		return filepath.Join(ws, cleaned), nil
	}

	// Absolute path -- must match an allowed prefix. Compare against
	// the ORIGINAL forward-slash form (pathS), so the prefix check
	// works the same on Linux and Windows build hosts.
	prefixes := w.AllowAbsolutePrefixes
	if len(prefixes) == 0 {
		prefixes = DefaultWriteFileAbsolutePrefixes
	}
	prefixOk := false
	for _, p := range prefixes {
		if strings.HasPrefix(pathS+"/", p) || strings.HasPrefix(pathS, p) {
			prefixOk = true
			break
		}
	}
	if !prefixOk {
		return "", fmt.Errorf("write_file: absolute path %q not under any allowed prefix %v", pathS, prefixes)
	}
	// CRIT-2 mitigation (pentest finding 2026-05-23): a path passing
	// the absolute-prefix allowlist can still target an SSH-key drop,
	// dotfile poison, or root-cron entry -- those locations are
	// nominally under /root/ or /etc/ but are sensitive shapes.
	// validateWritePath enforces a deny-list that runs AFTER the
	// allow-prefix check.
	if err := validateWritePath(pathS); err != nil {
		return "", err
	}
	return pathS, nil
}

func (w WriteFileWrapper) engagementWorkspace(engagementID string) string {
	root := w.EngagementWorkspaceRoot
	if root == "" {
		root = filepath.Join(os.TempDir(), "auspex-write-file")
	}
	if engagementID == "" {
		engagementID = "default"
	}
	return filepath.Join(root, engagementID)
}

// looksLikeText returns true if the body is plausibly text (no NULs,
// no run of >32 control bytes). Permissive on purpose -- legitimate
// solver source files may contain unicode, escape sequences, etc.
func looksLikeText(s string) bool {
	if strings.IndexByte(s, 0) >= 0 {
		return false
	}
	ctrl := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		// Allow tab (9), LF (10), CR (13), and the visible ASCII range
		// + UTF-8 high bits. Reject the rest of the control range.
		if c < 32 && c != '\t' && c != '\n' && c != '\r' {
			ctrl++
			if ctrl > 32 {
				return false
			}
		}
	}
	return true
}
