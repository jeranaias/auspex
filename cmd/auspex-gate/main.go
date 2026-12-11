// Command auspex-gate evaluates a target against a signed engagement policy.
//
// Loads a signed engagement.signet.yaml, verifies the operator signature
// against a public key, and walks the policy's check pipeline against
// the supplied target. Exits 0 on allow, nonzero on refuse.
//
// Usage:
//
//	auspex-gate evaluate --policy <signed.signet.yaml> --pubkey <op.pub.pem> --target <ip-or-domain>
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/policy"
)

// Version is set by the build at link time.
var Version = "v0.1.0-dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(2)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:          "auspex-gate",
		Short:        "Evaluate targets against a signed engagement policy",
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(newEvaluateCmd())
	return root
}

func newEvaluateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "evaluate",
		Short: "Evaluate a target IP/CIDR/domain against a signed policy",
	}
	policyPath := cmd.Flags().String("policy", "", "Path to signed engagement.signet.yaml")
	pubkey := cmd.Flags().String("pubkey", "", "Operator public key (PKIX PEM)")
	target := cmd.Flags().String("target", "", "Target IP, CIDR, hostname, or URL")
	tool := cmd.Flags().String("tool", "", "Tool name (informational)")
	caller := cmd.Flags().String("caller", "operator", "Caller identifier")
	category := cmd.Flags().String("category", "",
		"Test category: recon_passive | recon_active | vuln_scan | exploitation | post_exploitation | destructive")
	riskTier := cmd.Flags().String("risk-tier", "",
		"Request risk tier: T0..T7 (default T0)")
	atArg := cmd.Flags().String("at", "",
		"Evaluate as if this were the current time (RFC3339, e.g., 2026-05-25T10:00:00Z); default: now")
	clearance := cmd.Flags().String("clearance", "",
		"Caller clearance: UNCLASS | UNCLASS//FOUO | CUI | SECRET | TS | TS//SCI")
	action := cmd.Flags().String("action", "",
		"Action class: scan | social_eng | physical | persistence | exfil | cred_reuse | destruction")
	auditPath := cmd.Flags().String("audit", "",
		"Audit chain JSONL path; if set, the decision is logged")
	auditKey := cmd.Flags().String("audit-key", "",
		"Hex-encoded HMAC key file (required when --audit set)")
	engagementID := cmd.Flags().String("engagement-id", "",
		"Engagement ID for audit (defaults to policy's engagement_id)")

	_ = cmd.MarkFlagRequired("policy")
	_ = cmd.MarkFlagRequired("pubkey")
	_ = cmd.MarkFlagRequired("target")

	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		pub, err := policy.LoadPublicKey(*pubkey)
		if err != nil {
			return err
		}

		g, err := gate.Open(*policyPath, pub)
		if err != nil {
			return err
		}

		at := time.Now().UTC()
		if *atArg != "" {
			parsed, err := time.Parse(time.RFC3339, *atArg)
			if err != nil {
				return fmt.Errorf("--at: %w", err)
			}
			at = parsed.UTC()
		}
		req := gate.Request{
			Target:          *target,
			Tool:            *tool,
			Caller:          *caller,
			Category:        gate.Category(*category),
			RiskTier:        gate.RiskTier(*riskTier),
			CallerClearance: *clearance,
			Action:          *action,
			At:              at,
		}

		result := g.Evaluate(req)

		// Print result
		out := cmd.OutOrStdout()
		fmt.Fprintln(out, result.String())
		if len(result.Detail) > 0 {
			for k, v := range result.Detail {
				fmt.Fprintf(out, "  %s: %v\n", k, v)
			}
		}

		// Optionally log to audit chain
		if *auditPath != "" {
			if *auditKey == "" {
				return fmt.Errorf("--audit set without --audit-key")
			}
			key, err := readHexKey(*auditKey)
			if err != nil {
				return err
			}
			w, err := audit.NewWriter(*auditPath, key)
			if err != nil {
				return err
			}
			defer w.Close()

			engID := *engagementID
			if engID == "" {
				engID = g.EngagementID
			}

			outcome := audit.OutcomeAllow
			switch result.Decision {
			case gate.DecisionRefuse:
				outcome = audit.OutcomeRefuse
			case gate.DecisionEscalate:
				outcome = audit.OutcomeEscalate
			}

			_, err = w.Append(audit.Entry{
				EngagementID: engID,
				Kind:         audit.KindCheckResult,
				Stage:        audit.StageAdmission,
				Check:        result.Check,
				Outcome:      outcome,
				Detail: map[string]any{
					"target": req.Target,
					"tool":   req.Tool,
					"caller": req.Caller,
					"reason": result.Reason,
					"detail": result.Detail,
				},
			})
			if err != nil {
				return fmt.Errorf("audit append: %w", err)
			}
		}

		// Exit code reflects decision
		if result.Decision != gate.DecisionAllow {
			os.Exit(1)
		}
		return nil
	}
	return cmd
}

func readHexKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return hex.DecodeString(strings.TrimSpace(string(data)))
}
