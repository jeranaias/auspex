// Command auspex-commit issues and verifies operator commitment receipts.
//
// A commitment receipt is an Ed25519-signed authorization for a specific
// tool-call request. The gate produces an escalation when a request
// requires HITL approval (T4+) or dual-control (T5+); the operator
// produces a receipt that the gate then accepts.
//
// Usage:
//
//	auspex-commit issue \
//	    --request request.yaml \
//	    --key operator.pem \
//	    --signed-by user-jdoe \
//	    --reason "approved" \
//	    --expires-in 30m \
//	    --output receipt.yaml
//
//	auspex-commit verify --receipt receipt.yaml --pubkey operator.pub.pem
package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/commitment"
	"github.com/thornveil-ai/auspex/internal/policy"
)

// Version is set by the build at link time.
var Version = "v0.1.0-dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:          "auspex-commit",
		Short:        "Issue and verify operator commitment receipts",
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(
		newIssueCmd(),
		newVerifyCmd(),
	)
	return root
}

func newIssueCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "issue",
		Short: "Issue a commitment receipt for a tool-call request",
	}
	requestPath := cmd.Flags().String("request", "",
		"Path to request YAML (RequestSummary fields)")
	keyPath := cmd.Flags().String("key", "", "Operator private key (PKCS8 PEM)")
	signedBy := cmd.Flags().String("signed-by", "", "Operator identifier (e.g., user-jdoe)")
	reason := cmd.Flags().String("reason", "", "Free-form approval justification")
	expiresIn := cmd.Flags().Duration("expires-in", 30*time.Minute,
		"Receipt validity duration (e.g., 30m, 4h)")
	output := cmd.Flags().StringP("output", "o", "-", "Output file (- for stdout)")

	_ = cmd.MarkFlagRequired("request")
	_ = cmd.MarkFlagRequired("key")
	_ = cmd.MarkFlagRequired("signed-by")
	_ = cmd.MarkFlagRequired("reason")

	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		req, err := loadRequest(*requestPath)
		if err != nil {
			return err
		}
		priv, err := policy.LoadPrivateKey(*keyPath)
		if err != nil {
			return err
		}
		receipt, err := commitment.Issue(commitment.IssueOptions{
			Request:   *req,
			SignedBy:  *signedBy,
			Reason:    *reason,
			ExpiresIn: *expiresIn,
		}, priv)
		if err != nil {
			return err
		}

		data, err := commitment.MarshalReceipt(receipt)
		if err != nil {
			return err
		}
		var w io.Writer
		if *output == "-" {
			w = cmd.OutOrStdout()
		} else {
			f, err := os.Create(*output) //nolint:gosec
			if err != nil {
				return err
			}
			defer f.Close() //nolint:errcheck
			w = f
		}
		_, err = w.Write(data)
		return err
	}
	return cmd
}

func newVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify a commitment receipt",
	}
	receiptPath := cmd.Flags().String("receipt", "", "Path to receipt YAML")
	pubkeyPath := cmd.Flags().String("pubkey", "", "Operator public key (PKIX PEM)")
	requestPath := cmd.Flags().String("request", "",
		"Optional: request YAML to bind-check against; if omitted, only signature+expiry are verified")

	_ = cmd.MarkFlagRequired("receipt")
	_ = cmd.MarkFlagRequired("pubkey")

	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		receipt, err := commitment.LoadReceipt(*receiptPath)
		if err != nil {
			return err
		}
		pub, err := policy.LoadPublicKey(*pubkeyPath)
		if err != nil {
			return err
		}

		var opts commitment.VerifyOptions
		if *requestPath != "" {
			req, err := loadRequest(*requestPath)
			if err != nil {
				return err
			}
			opts.Request = *req
		}

		if err := commitment.Verify(receipt, pub, opts); err != nil {
			fmt.Fprintf(cmd.OutOrStderr(), "verification FAILED: %v\n", err)
			return fmt.Errorf("verify failed")
		}

		out := cmd.OutOrStdout()
		fmt.Fprintln(out, "signature: VALID")
		fmt.Fprintf(out, "commitment_id: %s\n", receipt.CommitmentID)
		fmt.Fprintf(out, "engagement: %s\n", receipt.EngagementID)
		fmt.Fprintf(out, "signed_by: %s\n", receipt.SignedBy)
		fmt.Fprintf(out, "signed_at: %s\n", receipt.SignedAt.Format(time.RFC3339))
		fmt.Fprintf(out, "expires_at: %s\n", receipt.ExpiresAt.Format(time.RFC3339))
		fmt.Fprintf(out, "request_hash: %s\n", receipt.RequestHash)
		if receipt.Tool != "" {
			fmt.Fprintf(out, "tool: %s\n", receipt.Tool)
		}
		if receipt.Target != "" {
			fmt.Fprintf(out, "target: %s\n", receipt.Target)
		}
		if receipt.Reason != "" {
			fmt.Fprintf(out, "reason: %s\n", receipt.Reason)
		}
		return nil
	}
	return cmd
}

func loadRequest(path string) (*commitment.RequestSummary, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var rs commitment.RequestSummary
	if err := yaml.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("parse request: %w", err)
	}
	return &rs, nil
}
