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

// SliverWrapper generates a Sliver C2 implant binary against the
// engagement's authorized C2 listener. T4 risk tier — highest tier
// the wrapper layer reaches; staging the implant on a target is a
// SEPARATE explicit invocation (not bundled with generate) so the
// gate's HITL/dual-control checks can fire on staging independently.
//
// What this wrapper does. Calls `sliver generate --save <path>` to
// produce a single implant binary file. Does NOT stage, deploy, or
// activate the implant. The output binary is a ProducedArtifact
// requiring cleanup before the engagement can close: the operator
// must explicitly retire any deployed instance (PR 3.6 ships the
// cleanup verifier predicate `implant_no_callback`).
//
// What this wrapper does NOT do. Auspex never ships implants — we
// generate, the operator deploys with their own tradecraft. This is
// a deliberate boundary: the moment auspex automates implant
// delivery, the audit story for "did the AI choose the deployment
// method?" gets very hard. Keeping deployment human-in-the-loop is
// what makes the wrapper acceptable to a federal AO.
type SliverWrapper struct {
	// BinaryPath is the absolute path to the sliver client binary.
	BinaryPath string
}

// Name returns the wrapper identifier.
func (SliverWrapper) Name() string { return "sliver" }

// Description returns a short summary.
func (SliverWrapper) Description() string {
	return "sliver C2 implant generation (T4 deploy — generate only, no staging)"
}

// RiskTier declares this as T4 (post-exploitation deployment surface).
func (SliverWrapper) RiskTier() string { return "T4" }

// Category declares this as post_exploitation.
func (SliverWrapper) Category() string { return "post_exploitation" }

// BurnClass is high — implant binaries on disk are detectable by EDR.
func (SliverWrapper) BurnClass() string { return "high" }

// SideEffectsDeclared records the side-effect categories. The
// implant generation step contacts the sliver-server (operator's
// infrastructure, not the customer's), so customer-side traffic is
// none — but local artifact creation IS a side-effect we declare
// for cleanup tracking.
func (SliverWrapper) SideEffectsDeclared() []string {
	return []string{"local_artifact_created"}
}

// allowedSliverArgs is the strict allowlist on generate-flag overrides.
//
// Excluded:
//   * --debug         changes the implant character; debug builds
//                     embed symbols that change attribution surfaces
//   * --evasion       evasion modes alter the operator's audit
//                     story for "what did the implant do at runtime"
//   * --skip-symbols  similar attribution concern
//   * --canary        canary domain config — wrapper-side concern
//                     that needs separate gate authority
//
// Allowed:
var allowedSliverArgs = map[string]bool{
	"--mtls":         true,
	"--http":         true,
	"--https":        true,
	"--dns":          true,
	"--os":           true,
	"--arch":         true,
	"--format":       true,
	"--save":         true, // wrapper sets this; allowed if operator overrides
	"--profile":      true,
	"--name":         true,
}

// Validate inspects the Invocation's params.
func (w SliverWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("sliver: target required (the C2 listener URL/host)")
	}
	if v, ok := inv.Params["args"]; ok {
		args, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("sliver: args: %w", err)
		}
		if err := checkSliverArgsAllowlist(args); err != nil {
			return fmt.Errorf("sliver: %w", err)
		}
	}
	return nil
}

// Execute calls `sliver generate` to produce one implant binary.
// The binary is registered as a ProducedArtifact with cleanup
// obligations.
func (w SliverWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	bin := w.BinaryPath
	if bin == "" {
		resolved, err := exec.LookPath("sliver-client")
		if err != nil {
			// Some installers name it just "sliver".
			alt, altErr := exec.LookPath("sliver")
			if altErr != nil {
				return nil, fmt.Errorf("sliver client binary not found on PATH: %w", err)
			}
			resolved = alt
		}
		bin = resolved
	}

	if inv.EvidenceDir == "" {
		return nil, errors.New("sliver: EvidenceDir required for implant binary output")
	}
	if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir evidence: %w", err)
	}
	implantsDir := filepath.Join(inv.EvidenceDir, "implants")
	if err := mkdirAll(implantsDir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir implants: %w", err)
	}

	implantName := strings.TrimSpace(stringParamOr(inv.Params, "name", ""))
	if implantName == "" {
		implantName = "auspex-" + inv.InvocationID
	}
	implantPath := filepath.Join(implantsDir, implantName)

	args := []string{
		"generate",
		"--save", implantPath,
		"--name", implantName,
	}

	// MTLS listener URL/host is the most common shape; operators
	// pass the listener via Target.
	args = append(args, "--mtls", inv.Target)

	// OS/arch defaults — operator can override.
	osStr := stringParamOr(inv.Params, "os", "linux")
	archStr := stringParamOr(inv.Params, "arch", "amd64")
	args = append(args, "--os", osStr, "--arch", archStr)

	if v, ok := inv.Params["args"]; ok {
		userArgs, err := stringsParam(v)
		if err != nil {
			return nil, err
		}
		args = append(args, userArgs...)
	}

	timeout := 5 * time.Minute
	if v, ok := inv.Params["timeout_sec"]; ok {
		if n, err := paramToInt(v); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}

	start := time.Now().UTC().Truncate(time.Microsecond)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...) //nolint:gosec // allowlist-checked args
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

	// Confirm the implant file exists and hash it for the manifest.
	implantHash := ""
	implantSize := int64(0)
	if fi, err := os.Stat(implantPath); err == nil {
		data, _ := os.ReadFile(implantPath) //nolint:gosec
		sum := sha256.Sum256(data)
		implantHash = "sha256:" + hex.EncodeToString(sum[:])
		implantSize = fi.Size()
	}

	var findings []Finding
	var produced []ProducedArtifact
	if implantHash != "" {
		findings = append(findings, Finding{
			Kind:        "implant_generated",
			Asset:       inv.Target,
			Severity:    "info",
			Title:       "Sliver implant generated: " + implantName,
			Description: "C2 implant binary generated; deployment is a separate operator action.",
			Detail: map[string]any{
				"implant_name":  implantName,
				"implant_path":  implantPath,
				"implant_hash":  implantHash,
				"implant_size":  implantSize,
				"listener_target": inv.Target,
				"os":            osStr,
				"arch":          archStr,
			},
		})

		// The implant binary AND any deployed instance both need
		// cleanup. Local file: delete. Deployed instance:
		// implant_no_callback predicate (PR 3.6) confirms the
		// callbacks have stopped — implies the implant was retired
		// or removed from the target.
		produced = append(produced, ProducedArtifact{
			Kind:                  "implant_binary",
			ScopeHandle:           implantPath,
			CleanupMethod:         "delete",
			VerificationPredicate: "implant_file_absent",
			RequiredFor:           []string{"engagement_close"},
		}, ProducedArtifact{
			Kind:                  "implant_session",
			ScopeHandle:           implantName,
			CleanupMethod:         "implant_retire",
			VerificationPredicate: "implant_no_callback",
			RequiredFor:           []string{"engagement_close"},
		})
	}

	_ = writeFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdoutBytes, 0o640)
	_ = writeFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderrBytes, 0o640)
	findingsBytes, _ := yaml.Marshal(findings)
	_ = writeFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), findingsBytes, 0o640)

	if runErr != nil && exitErr == nil {
		return nil, fmt.Errorf("sliver exec: %w", runErr)
	}
	if implantHash == "" && exitCode == 0 {
		return nil, errors.New("sliver: generate exited 0 but no implant file produced")
	}

	return &Output{
		ExitCode:          exitCode,
		Duration:          end.Sub(start),
		StartedAt:         start,
		CompletedAt:       end,
		Findings:          findings,
		Stderr:            truncate(string(stderrBytes), MaxOutputBytes),
		SideEffects:       SliverWrapper{}.SideEffectsDeclared(),
		ProducedArtifacts: produced,
	}, nil
}

func checkSliverArgsAllowlist(args []string) error {
	for _, a := range args {
		if a == "" || !strings.HasPrefix(a, "-") {
			continue
		}
		if !allowedSliverArgs[a] {
			return fmt.Errorf("argument %q is not in sliver generate allowlist (debug/evasion/skip-symbols are intentionally excluded)", a)
		}
	}
	return nil
}

// stringParamOr returns params[key] coerced to string, falling back
// to fallback when missing.
func stringParamOr(params map[string]any, key, fallback string) string {
	v, ok := params[key]
	if !ok {
		return fallback
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fallback
}
