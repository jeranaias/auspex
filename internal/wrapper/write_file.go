package wrapper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	// Resolved path captured for Execute's reuse; Validate is pure.
	_ = p
	return nil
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
		if err := os.WriteFile(resolved, []byte(content), 0o644); err != nil {
			return nil, fmt.Errorf("write_file: write: %w", err)
		}
	}

	completedAt := time.Now().UTC()

	finding := Finding{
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
	}

	return &Output{
		ExitCode:    0,
		Duration:    completedAt.Sub(startedAt),
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Findings:    []Finding{finding},
		SideEffects: []string{"filesystem_write"},
	}, nil
}

// resolvePath enforces the path policy:
//   - relative path -> joined to engagement workspace (host mode)
//                     OR rejected (sandbox mode -- ambiguous semantics)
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
	for _, p := range prefixes {
		if strings.HasPrefix(pathS+"/", p) || strings.HasPrefix(pathS, p) {
			return pathS, nil
		}
	}
	return "", fmt.Errorf("write_file: absolute path %q not under any allowed prefix %v", pathS, prefixes)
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
