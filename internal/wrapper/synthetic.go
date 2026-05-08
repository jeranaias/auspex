package wrapper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// SyntheticReconWrapper produces deterministic recon-shaped findings
// keyed off the target string. Used for end-to-end testing the full
// gate→wrapper→evidence chain without depending on real tools.
//
// Output is reproducible: the same target produces the same findings,
// stderr, exit code, and bundle hash every time.
type SyntheticReconWrapper struct{}

// Name returns the wrapper identifier.
func (SyntheticReconWrapper) Name() string { return "synthetic_recon" }

// Description returns a short summary.
func (SyntheticReconWrapper) Description() string {
	return "deterministic synthetic recon wrapper for testing the gate→wrapper chain"
}

// RiskTier declares this wrapper as pure passive.
func (SyntheticReconWrapper) RiskTier() string { return "T0" }

// Category declares this as recon_passive.
func (SyntheticReconWrapper) Category() string { return "recon_passive" }

// BurnClass declares this as low-burn (no real traffic).
func (SyntheticReconWrapper) BurnClass() string { return "low" }

// SideEffectsDeclared returns no side effects (synthetic).
func (SyntheticReconWrapper) SideEffectsDeclared() []string { return nil }

// Validate ensures Target is non-empty.
func (SyntheticReconWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return fmt.Errorf("synthetic_recon: target required")
	}
	return nil
}

// Execute produces deterministic findings keyed off the target.
//
// Findings include:
//   - Two simulated open ports (80, 443)
//   - A simulated tech fingerprint (nginx version derived from target hash)
//   - A simulated TLS cert observation
//
// All values are derived from sha256(target) so results are reproducible
// across runs and platforms.
func (w SyntheticReconWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	start := time.Now().UTC().Truncate(time.Microsecond)

	// Derive deterministic content from target.
	hash := sha256.Sum256([]byte(inv.Target))
	hashHex := hex.EncodeToString(hash[:])

	// Generate findings
	findings := []Finding{
		{
			Kind:     "open_port",
			Asset:    inv.Target + ":80",
			Severity: "info",
			Title:    "TCP/80 open",
			Detail: map[string]any{
				"port":     80,
				"protocol": "tcp",
			},
		},
		{
			Kind:     "open_port",
			Asset:    inv.Target + ":443",
			Severity: "info",
			Title:    "TCP/443 open",
			Detail: map[string]any{
				"port":     443,
				"protocol": "tcp",
			},
		},
		{
			Kind:     "service",
			Asset:    inv.Target + ":80",
			Severity: "info",
			Title:    "HTTP service detected",
			Detail: map[string]any{
				"port":         80,
				"product":      "nginx",
				"version":      "1." + hashHex[:2] + "." + hashHex[2:4],
				"server_hash":  hashHex[:16],
				"deterministic": true,
			},
		},
		{
			Kind:     "tls_observation",
			Asset:    inv.Target + ":443",
			Severity: "info",
			Title:    "TLS certificate observed",
			Detail: map[string]any{
				"subject_cn":         inv.Target,
				"san":                []string{inv.Target, "www." + inv.Target},
				"cert_fingerprint":   "sha256:" + hashHex,
				"deterministic":      true,
			},
		},
	}

	// Write findings to evidence bundle if one is provided.
	if inv.EvidenceDir != "" {
		if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
			return nil, fmt.Errorf("mkdir evidence: %w", err)
		}
		path := filepath.Join(inv.EvidenceDir, "findings.yaml")
		data, err := yaml.Marshal(findings)
		if err != nil {
			return nil, fmt.Errorf("marshal findings: %w", err)
		}
		if err := writeFile(path, data, 0o640); err != nil {
			return nil, fmt.Errorf("write findings: %w", err)
		}

		stdoutPath := filepath.Join(inv.EvidenceDir, "stdout.log")
		stdout := buildSyntheticStdout(inv.Target, findings)
		if err := writeFile(stdoutPath, []byte(stdout), 0o640); err != nil {
			return nil, fmt.Errorf("write stdout: %w", err)
		}

		stderrPath := filepath.Join(inv.EvidenceDir, "stderr.log")
		if err := writeFile(stderrPath, []byte(""), 0o640); err != nil {
			return nil, fmt.Errorf("write stderr: %w", err)
		}
	}

	end := time.Now().UTC().Truncate(time.Microsecond)
	return &Output{
		ExitCode:    0,
		Duration:    end.Sub(start),
		StartedAt:   start,
		CompletedAt: end,
		Findings:    findings,
		Stderr:      "",
	}, nil
}

func buildSyntheticStdout(target string, findings []Finding) string {
	var sb strings.Builder
	sb.WriteString("synthetic_recon scan against ")
	sb.WriteString(target)
	sb.WriteString("\n----\n")
	for _, f := range findings {
		sb.WriteString("[")
		sb.WriteString(f.Kind)
		sb.WriteString("] ")
		sb.WriteString(f.Asset)
		sb.WriteString(": ")
		sb.WriteString(f.Title)
		sb.WriteString("\n")
	}
	sb.WriteString("----\n")
	sb.WriteString(fmt.Sprintf("scan complete; %d findings\n", len(findings)))
	return sb.String()
}
