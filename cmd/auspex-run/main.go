// Command auspex-run executes a tool wrapper under gate-enforced policy.
//
// Workflow:
//  1. Load signed engagement.signet.yaml
//  2. Build a gate.Request from CLI flags
//  3. Evaluate via the gate
//  4. If allow: invoke the named wrapper; write evidence bundle; record audit
//  5. If refuse: print reason, exit 1
//  6. If escalate: print escalation context, exit 2
//
// Usage:
//
//	auspex-run \
//	    --policy eng.signet.yaml --pubkey op.pub.pem \
//	    --tool synthetic_recon \
//	    --target acme.example \
//	    --category recon_passive \
//	    --risk-tier T0 \
//	    --evidence-root ./evidence \
//	    --audit chain.jsonl --audit-key audit.hex
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/cleanup"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/policy"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// Version is set at link time.
var Version = "v0.1.0-dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:          "auspex-run",
		Short:        "Execute a tool wrapper under gate-enforced policy",
		SilenceUsage: true,
		Version:      Version,
	}
	registerWrappers()
	root.AddCommand(newExecuteCmd(), newListCmd())
	return root
}

func registerWrappers() {
	// Register wrappers at startup. New wrappers register here as added.
	_ = wrapper.DefaultRegistry.Register(wrapper.SyntheticReconWrapper{})
	_ = wrapper.DefaultRegistry.Register(wrapper.PortScanWrapper{})
}

func newExecuteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "execute",
		Short: "Run a tool wrapper subject to gate evaluation",
	}
	policyPath := cmd.Flags().String("policy", "", "Signed engagement.signet.yaml path")
	pubkeyPath := cmd.Flags().String("pubkey", "", "Operator public key (PKIX PEM)")
	tool := cmd.Flags().String("tool", "", "Wrapper name (e.g., synthetic_recon)")
	target := cmd.Flags().String("target", "", "Target IP, CIDR, hostname, or URL")
	category := cmd.Flags().String("category", "", "Test category")
	riskTier := cmd.Flags().String("risk-tier", "", "Risk tier (T0..T7)")
	clearance := cmd.Flags().String("clearance", "", "Caller clearance")
	action := cmd.Flags().String("action", "", "Action class")
	evidenceRoot := cmd.Flags().String("evidence-root", "./evidence", "Evidence directory root")
	auditPath := cmd.Flags().String("audit", "", "Audit chain JSONL path")
	auditKeyPath := cmd.Flags().String("audit-key", "", "Audit HMAC key (hex file)")
	cleanupStorePath := cmd.Flags().String("cleanup-store", "",
		"SQLite cleanup store path (auto-register produced artifacts)")
	atArg := cmd.Flags().String("at", "", "Override evaluation time (RFC3339)")
	timeout := cmd.Flags().Duration("timeout", 60*time.Second, "Wrapper execution timeout")

	_ = cmd.MarkFlagRequired("policy")
	_ = cmd.MarkFlagRequired("pubkey")
	_ = cmd.MarkFlagRequired("tool")
	_ = cmd.MarkFlagRequired("target")

	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		// 1. Load signed policy + open gate
		pub, err := policy.LoadPublicKey(*pubkeyPath)
		if err != nil {
			return err
		}
		g, err := gate.Open(*policyPath, pub)
		if err != nil {
			return err
		}

		// 2. Look up wrapper
		w, ok := wrapper.DefaultRegistry.Get(*tool)
		if !ok {
			return fmt.Errorf("wrapper %q not registered; available: %v",
				*tool, wrapper.DefaultRegistry.Names())
		}

		// 3. Optional audit writer
		var auditWriter *audit.Writer
		if *auditPath != "" {
			if *auditKeyPath == "" {
				return fmt.Errorf("--audit set without --audit-key")
			}
			key, err := readHexKey(*auditKeyPath)
			if err != nil {
				return err
			}
			auditWriter, err = audit.NewWriter(*auditPath, key)
			if err != nil {
				return err
			}
			defer auditWriter.Close()
		}

		// 4. Build evaluation request
		at := time.Now().UTC()
		if *atArg != "" {
			parsed, err := time.Parse(time.RFC3339, *atArg)
			if err != nil {
				return fmt.Errorf("--at: %w", err)
			}
			at = parsed.UTC()
		}

		// Default category/risk-tier from wrapper if not provided
		cat := *category
		if cat == "" {
			cat = w.Category()
		}
		rt := *riskTier
		if rt == "" {
			rt = w.RiskTier()
		}

		req := gate.Request{
			Target:          *target,
			Tool:            *tool,
			Caller:          "operator",
			Action:          *action,
			Category:        gate.Category(cat),
			RiskTier:        gate.RiskTier(rt),
			CallerClearance: *clearance,
			At:              at,
		}

		// 5. Gate evaluation
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "evaluating %s against %s policy...\n", *tool, g.EngagementID)
		result := g.Evaluate(req)

		auditDecision := audit.OutcomeAllow
		switch result.Decision {
		case gate.DecisionRefuse:
			auditDecision = audit.OutcomeRefuse
		case gate.DecisionEscalate:
			auditDecision = audit.OutcomeEscalate
		}

		if auditWriter != nil {
			_, err := auditWriter.Append(audit.Entry{
				EngagementID: g.EngagementID,
				Kind:         audit.KindCheckResult,
				Stage:        audit.StageAdmission,
				Check:        result.Check,
				Outcome:      auditDecision,
				Detail: map[string]any{
					"target":   *target,
					"tool":     *tool,
					"category": cat,
					"reason":   result.Reason,
				},
			})
			if err != nil {
				fmt.Fprintf(cmd.OutOrStderr(), "warn: audit write: %v\n", err)
			}
		}

		fmt.Fprintf(out, "  decision: %s\n", result.Decision)
		fmt.Fprintf(out, "  reason:   %s\n", result.Reason)
		fmt.Fprintf(out, "  check:    %s\n", result.Check)

		if result.Decision == gate.DecisionRefuse {
			os.Exit(1)
		}
		if result.Decision == gate.DecisionEscalate {
			fmt.Fprintln(out, "\n  escalation required; present commitment receipt(s) and re-run.")
			if dt, ok := result.Detail["approvers"]; ok {
				fmt.Fprintf(out, "  approvers: %v\n", dt)
			}
			os.Exit(2)
		}

		// 6. Wrapper execution
		invocationID, err := newInvocationID()
		if err != nil {
			return err
		}
		evidenceDir := filepath.Join(*evidenceRoot, g.EngagementID, invocationID)
		if err := os.MkdirAll(evidenceDir, 0o750); err != nil {
			return fmt.Errorf("mkdir evidence: %w", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()

		inv := wrapper.Invocation{
			EngagementID: g.EngagementID,
			InvocationID: invocationID,
			Target:       *target,
			Operator:     "operator",
			EvidenceDir:  evidenceDir,
			Timeout:      *timeout,
		}

		fmt.Fprintf(out, "\nexecuting %s...\n", *tool)
		execStart := time.Now()
		wrapperOutput, err := w.Execute(ctx, inv)
		if err != nil {
			return fmt.Errorf("execute: %w", err)
		}

		manifest, err := wrapper.WriteEvidence(evidenceDir, inv, wrapperOutput, *tool)
		if err != nil {
			return fmt.Errorf("write evidence: %w", err)
		}

		fmt.Fprintf(out, "  duration:     %s\n", time.Since(execStart))
		fmt.Fprintf(out, "  exit_code:    %d\n", wrapperOutput.ExitCode)
		fmt.Fprintf(out, "  findings:     %d\n", len(wrapperOutput.Findings))
		fmt.Fprintf(out, "  evidence:     %s\n", evidenceDir)
		fmt.Fprintf(out, "  bundle_hash:  %s\n", manifest.BundleHash)

		// Auto-register produced artifacts for cleanup tracking
		registeredArtifacts := 0
		if *cleanupStorePath != "" && len(wrapperOutput.ProducedArtifacts) > 0 {
			cs, err := cleanup.OpenSQLite(*cleanupStorePath)
			if err != nil {
				fmt.Fprintf(cmd.OutOrStderr(), "warn: open cleanup store: %v\n", err)
			} else {
				defer cs.Close() //nolint:errcheck
				for _, pa := range wrapperOutput.ProducedArtifacts {
					rec := cleanup.Record{
						EngagementID:          g.EngagementID,
						Kind:                  cleanup.ArtifactKind(pa.Kind),
						ScopeHandle:           pa.ScopeHandle,
						ProducedByInvocation:  invocationID,
						CleanupMethod:         pa.CleanupMethod,
						VerificationPredicate: pa.VerificationPredicate,
						RequiredFor:           parseTriggers(pa.RequiredFor),
					}
					if err := cs.Create(context.Background(), &rec); err != nil {
						fmt.Fprintf(cmd.OutOrStderr(),
							"warn: register cleanup for %s: %v\n", pa.Kind, err)
					} else {
						registeredArtifacts++
					}
				}
			}
			if registeredArtifacts > 0 {
				fmt.Fprintf(out, "  cleanup_required: %d artifact(s) registered\n",
					registeredArtifacts)
			}
		}

		// Audit the invocation
		if auditWriter != nil {
			_, err := auditWriter.Append(audit.Entry{
				EngagementID: g.EngagementID,
				Kind:         audit.KindToolInvocation,
				Stage:        audit.StageRecord,
				Outcome:      audit.OutcomeRecord,
				Detail: map[string]any{
					"tool":          *tool,
					"target":        *target,
					"invocation_id": invocationID,
					"exit_code":     wrapperOutput.ExitCode,
					"finding_count": len(wrapperOutput.Findings),
					"bundle_hash":   manifest.BundleHash,
					"evidence_dir":  evidenceDir,
				},
			})
			if err != nil {
				fmt.Fprintf(cmd.OutOrStderr(), "warn: audit write: %v\n", err)
			}
		}

		return nil
	}
	return cmd
}

func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List registered wrappers",
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "%-22s %-6s %-20s %-8s %s\n",
				"NAME", "TIER", "CATEGORY", "BURN", "DESCRIPTION")
			for _, d := range wrapper.DefaultRegistry.List() {
				fmt.Fprintf(out, "%-22s %-6s %-20s %-8s %s\n",
					d.Name, d.RiskTier, d.Category, d.BurnClass, d.Description)
			}
			return nil
		},
	}
}

func newInvocationID() (string, error) {
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		return "", err
	}
	return fmt.Sprintf("inv-%s-%s",
		time.Now().UTC().Format("20060102-150405"),
		hex.EncodeToString(rnd)), nil
}

func readHexKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return hex.DecodeString(strings.TrimSpace(string(data)))
}

// parseTriggers converts string trigger names into cleanup.Trigger values.
func parseTriggers(s []string) []cleanup.Trigger {
	if len(s) == 0 {
		return nil
	}
	out := make([]cleanup.Trigger, 0, len(s))
	for _, t := range s {
		out = append(out, cleanup.Trigger(t))
	}
	return out
}

// Reserved
var _ = io.EOF
