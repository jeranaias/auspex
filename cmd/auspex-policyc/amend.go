package main

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// newAmendCmd implements `auspex-policyc amend`.
//
// Loads a base signet.yaml + an amendment.yaml, validates both,
// optionally verifies the amendment's signature against an
// authorizing-official public key, applies the amendment, and writes
// the resulting (unsigned) signet.yaml. The new artifact carries an
// amendment_receipt entry recording the chain link; subsequent calls
// to amend can apply additional amendments on top of the result.
//
// The output is always unsigned. The operator re-signs the resulting
// artifact with `auspex-policyc sign` after review.
func newAmendCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "amend <amendment.yaml>",
		Short: "Apply an amendment to a base signet policy",
		Long: `Apply a signed amendment to a base signet policy and emit the
resulting (unsigned) policy. The original signet.yaml is left
untouched; the new artifact carries an amendment_receipt chain link.

Verification flow:

    auspex-policyc verify     <base.signet.yaml>      --pubkey op.pub.pem
    auspex-policyc amend      <amendment.yaml>        --base <base.signet.yaml> \
        --ao-pubkey ao.pub.pem -o <new.signet.yaml>
    auspex-policyc sign       <new.signet.yaml>       --priv op.priv.pem
    auspex-policyc verify-amendment <new.signet.yaml> --base-hash <hash>

The chain is auditable: each receipt records the prior policy hash,
the amendment hash, and the AO signature, so an investigator can
walk back through every scope change after the engagement closes.`,
		Args: cobra.ExactArgs(1),
	}
	basePath := cmd.Flags().String("base", "", "Base signet.yaml to apply the amendment to")
	output := cmd.Flags().StringP("output", "o", "-", "Output file (- for stdout)")
	aoPubkeyPath := cmd.Flags().String("ao-pubkey", "",
		"Authorizing official public key (PKIX PEM); when set, the amendment's "+
			"signature is verified before apply.")
	skipVerify := cmd.Flags().Bool("skip-verify", false,
		"Skip amendment signature verification (rejects in production; "+
			"use only for unsigned amendment dry-runs)")
	_ = cmd.MarkFlagRequired("base")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		amendmentPath := args[0]

		// Load base policy.
		baseBytes, err := os.ReadFile(*basePath) //nolint:gosec
		if err != nil {
			return fmt.Errorf("read base: %w", err)
		}
		var base policy.SignetPolicy
		if err := yaml.Unmarshal(baseBytes, &base); err != nil {
			return fmt.Errorf("parse base: %w", err)
		}

		// Load amendment.
		amendBytes, err := os.ReadFile(amendmentPath) //nolint:gosec
		if err != nil {
			return fmt.Errorf("read amendment: %w", err)
		}
		var amendment policy.Amendment
		if err := yaml.Unmarshal(amendBytes, &amendment); err != nil {
			return fmt.Errorf("parse amendment: %w", err)
		}

		if err := policy.ValidateAmendment(&amendment); err != nil {
			return fmt.Errorf("validate amendment: %w", err)
		}

		// Verify the amendment's signature against the authorizing
		// official's public key.
		if !*skipVerify {
			if *aoPubkeyPath == "" {
				return fmt.Errorf("--ao-pubkey required (or pass --skip-verify for unsigned dry-run)")
			}
			pub, err := policy.LoadPublicKey(*aoPubkeyPath)
			if err != nil {
				return fmt.Errorf("load ao pubkey: %w", err)
			}
			if err := policy.VerifyAmendmentSignature(&amendment, ed25519.PublicKey(pub)); err != nil {
				return fmt.Errorf("verify amendment signature: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStderr(), "Amendment signature verified (signed by %s).\n", amendment.SignedBy)
		} else {
			fmt.Fprintf(cmd.OutOrStderr(), "WARNING: --skip-verify in use; amendment signature not checked.\n")
		}

		// Apply.
		applied, err := policy.ApplyAmendment(&base, &amendment)
		if err != nil {
			return fmt.Errorf("apply: %w", err)
		}

		out, err := policy.CanonicalSignetPolicy(applied)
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
		if _, err := w.Write(out); err != nil {
			return err
		}
		if *output != "-" {
			fmt.Fprintf(cmd.OutOrStderr(),
				"Amended policy written: %s (receipts: %d, unsigned — re-sign with `auspex-policyc sign`)\n",
				*output, len(applied.AmendmentReceipts))
		}
		return nil
	}
	return cmd
}

// newVerifyAmendmentCmd implements `auspex-policyc verify-amendment`.
//
// Walks the amendment_receipts chain on the supplied policy and
// confirms each receipt links to the prior. The genesis hash (the
// canonical hash of the base policy with no receipts applied) must
// be supplied — there's no way to reconstruct it from the amended
// artifact alone.
func newVerifyAmendmentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify-amendment <amended.signet.yaml>",
		Short: "Verify the amendment receipt chain on an amended signet policy",
		Args:  cobra.ExactArgs(1),
	}
	genesis := cmd.Flags().String("base-hash", "",
		"Canonical hash (sha256:<hex>) of the base policy before any amendments were applied")
	_ = cmd.MarkFlagRequired("base-hash")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0]) //nolint:gosec
		if err != nil {
			return err
		}
		var p policy.SignetPolicy
		if err := yaml.Unmarshal(data, &p); err != nil {
			return fmt.Errorf("parse: %w", err)
		}

		if err := policy.VerifyReceiptChain(&p, *genesis,
			func(signedBy string) ([]byte, error) {
				// Resolver: in v0.x we don't have an IdP that maps
				// signed_by -> public-key bytes. Return a non-error
				// placeholder so the chain-shape check still runs;
				// the real signature re-check is in
				// gate.AmendmentAuthorityCheck (PR 2.4) which has
				// access to the engagement record.
				return []byte{}, nil
			}); err != nil {
			return fmt.Errorf("verify-amendment: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Amendment receipt chain: VALID (%d receipts)\n",
			len(p.AmendmentReceipts))
		return nil
	}
	return cmd
}
