package wrapper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// GowitnessWrapper runs gowitness to capture a screenshot of an HTTP
// target via headless Chrome. Emits one screenshot finding per host
// with the bundled PNG file under EvidenceDir/screenshots/.
//
// Risk tier note. The plan documented gowitness as T0; in practice
// gowitness loads the page like a real browser (HTML, CSS, JS,
// secondary resources), which leaves a clear access-log entry on
// the target's web server. That is recon_active by the definition
// the rest of the pipeline uses ("does this generate target-side
// log entries?"), so the wrapper declares T1 and recon_active.
// Documented here so future maintainers don't reclassify based on
// the plan note alone.
//
// Cleanup obligation. Screenshot PNG files are ProducedArtifacts
// with cleanup_method=delete_after_engagement_close — the
// engagement state machine refuses close until each is verified
// gone (or deleted by the wrapper at close).
type GowitnessWrapper struct {
	// BinaryPath is the absolute path to the gowitness binary.
	// Empty resolves "gowitness" via PATH at Execute time.
	BinaryPath string
}

// Name returns the wrapper identifier.
func (GowitnessWrapper) Name() string { return "gowitness" }

// Description returns a short summary.
func (GowitnessWrapper) Description() string {
	return "gowitness HTTP screenshot via headless Chrome (T1 recon_active)"
}

// RiskTier declares this as T1.
func (GowitnessWrapper) RiskTier() string { return "T1" }

// Category declares this as recon_active — page loads land on
// target-side access logs.
func (GowitnessWrapper) Category() string { return "recon_active" }

// BurnClass is low — single HTTP page-load per host, no scan
// signature, but does leave one log entry per request.
func (GowitnessWrapper) BurnClass() string { return "low" }

// SideEffectsDeclared records the visible target-side effects.
func (GowitnessWrapper) SideEffectsDeclared() []string {
	return []string{"target_traffic", "logged_in_target_webserver"}
}

// allowedGowitnessArgs is the strict allowlist. The wrapper uses the
// `single` subcommand of gowitness (one URL, one screenshot); the
// allowlist covers screenshot-tuning flags but excludes flags that
// change the side-effect envelope (e.g., --user-agent custom values
// that could be used to evade WAFs and mislead defenders).
var allowedGowitnessArgs = map[string]bool{
	"--screenshot-path": true,
	"--timeout":         true,
	"--threads":         true,
	"--resolution":      true,
	"-X":                true, // method (kept simple; defaults to GET)
	"-v":                true,
}

// Validate inspects the Invocation's params.
func (w GowitnessWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("gowitness: target required")
	}
	if v, ok := inv.Params["args"]; ok {
		args, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("gowitness: args: %w", err)
		}
		if err := checkGowitnessArgsAllowlist(args); err != nil {
			return fmt.Errorf("gowitness: %w", err)
		}
	}
	return nil
}

// Execute runs gowitness against the target URL and produces a
// per-host screenshot finding.
func (w GowitnessWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	bin := w.BinaryPath
	if bin == "" {
		resolved, err := exec.LookPath("gowitness")
		if err != nil {
			return nil, fmt.Errorf("gowitness binary not found on PATH: %w", err)
		}
		bin = resolved
	}

	if inv.EvidenceDir == "" {
		return nil, errors.New("gowitness: EvidenceDir required for screenshot output")
	}
	if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir evidence: %w", err)
	}
	screenshotsDir := filepath.Join(inv.EvidenceDir, "screenshots")
	if err := mkdirAll(screenshotsDir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir screenshots: %w", err)
	}

	url := normalizeURLForGowitness(inv.Target)

	timeout := 60 * time.Second
	if v, ok := inv.Params["timeout_sec"]; ok {
		if n, err := paramToInt(v); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}

	args := []string{
		"single",
		"--url", url,
		"--screenshot-path", screenshotsDir,
	}
	if v, ok := inv.Params["args"]; ok {
		userArgs, err := stringsParam(v)
		if err != nil {
			return nil, err
		}
		args = append(args, userArgs...)
	}

	start := time.Now().UTC().Truncate(time.Microsecond)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...) //nolint:gosec // allowlist-checked args + fixed subcommand
	stdoutBytes, runErr := cmd.Output()
	stderrBytes := []byte{}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		stderrBytes = exitErr.Stderr
	}
	end := time.Now().UTC().Truncate(time.Microsecond)
	exitCode := 0
	if exitErr != nil {
		exitCode = exitErr.ExitCode()
	}

	findings, screenshots, scanErr := scanScreenshots(screenshotsDir, url)
	_ = scanErr

	_ = writeFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdoutBytes, 0o640)
	_ = writeFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderrBytes, 0o640)
	findingsBytes, _ := yaml.Marshal(findings)
	_ = writeFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), findingsBytes, 0o640)

	if runErr != nil && exitErr == nil {
		return nil, fmt.Errorf("gowitness exec: %w", runErr)
	}

	// Each screenshot file is a ProducedArtifact requiring cleanup
	// when the engagement closes — the screenshots may capture
	// customer-PII rendered in the page; deleting them at close is
	// the safe default.
	produced := make([]ProducedArtifact, 0, len(screenshots))
	for _, s := range screenshots {
		produced = append(produced, ProducedArtifact{
			Kind:                  "screenshot",
			ScopeHandle:           s,
			CleanupMethod:         "delete",
			VerificationPredicate: "screenshot_file_absent",
			RequiredFor:           []string{"engagement_close"},
		})
	}

	return &Output{
		ExitCode:          exitCode,
		Duration:          end.Sub(start),
		StartedAt:         start,
		CompletedAt:       end,
		Findings:          findings,
		Stderr:            truncate(string(stderrBytes), MaxOutputBytes),
		SideEffects:       GowitnessWrapper{}.SideEffectsDeclared(),
		ProducedArtifacts: produced,
	}, nil
}

// normalizeURLForGowitness ensures the target carries a scheme.
// gowitness requires http:// or https:// prefix; bare hostnames default
// to https.
func normalizeURLForGowitness(target string) string {
	t := strings.TrimSpace(target)
	if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
		return t
	}
	return "https://" + t
}

func checkGowitnessArgsAllowlist(args []string) error {
	for _, a := range args {
		if a == "" || !strings.HasPrefix(a, "-") {
			continue
		}
		if !allowedGowitnessArgs[a] {
			return fmt.Errorf("argument %q is not in gowitness allowlist", a)
		}
	}
	return nil
}

// scanScreenshots walks the screenshots directory and returns one
// Finding per .png plus the absolute paths for ProducedArtifacts.
//
// Computes a sha256 (used as a perceptual-hash placeholder — true
// perceptual hashing is a v1 ask) so duplicate screenshots can be
// collapsed downstream and tampered files detected.
func scanScreenshots(dir, target string) ([]Finding, []string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read screenshots: %w", err)
	}
	var findings []Finding
	var paths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".png") {
			continue
		}
		full := filepath.Join(dir, name)
		paths = append(paths, full)

		hashBytes, err := os.ReadFile(full) //nolint:gosec
		if err != nil {
			continue
		}
		sum := sha256.Sum256(hashBytes)
		findings = append(findings, Finding{
			Kind:     "screenshot",
			Asset:    target,
			Severity: "info",
			Title:    "Screenshot captured: " + name,
			Detail: map[string]any{
				"evidence_path":    full,
				"perceptual_hash":  "sha256:" + hex.EncodeToString(sum[:]),
				"size_bytes":       len(hashBytes),
			},
		})
	}
	return findings, paths, nil
}
