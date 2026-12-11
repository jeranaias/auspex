package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/thornveil-ai/auspex/internal/audit"
)

// newAnchorCmd implements `auspex-audit anchor`.
//
// Anchors the chain head with a TSA-signed token. Two TSA modes:
//
//	--tsa-file <priv-pem>            FileTSA — local Ed25519, dev/test
//	--tsa-url  <https://...>         RFC 3161 HTTP TSA — v1 (returns
//	                                 ErrHTTPTSANotImplemented in v0.x)
//
// Anchoring writes a tsa_anchor entry to the chain whose Detail
// records the head digest, the issuer, and the token. The chain
// remains internally HMAC-chained; the anchor adds an external
// timestamp trust anchor that proves no entries existed BEFORE the
// stamp without the TSA's complicity, even if the chain's HMAC key
// is later compromised.
//
// Companion `gen-tsa-key` subcommand mints a fresh Ed25519 keypair
// suitable for FileTSA.
func newAnchorCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "anchor <chain.jsonl>",
		Short: "Anchor the audit chain head with a TSA-signed timestamp",
		Args:  cobra.ExactArgs(1),
	}
	keyPath := cmd.Flags().String("key", "", "HMAC key for the chain (hex file)")
	tsaFile := cmd.Flags().String("tsa-file", "",
		"FileTSA private-key path (Ed25519 PEM) — for dev/test only")
	tsaURL := cmd.Flags().String("tsa-url", "",
		"RFC 3161 TSA URL (v0.x: not yet implemented; use --tsa-file)")
	tsaIssuer := cmd.Flags().String("tsa-issuer", "",
		"Optional issuer label recorded in audit detail (defaults to file:<path> or rfc3161:<url>)")
	_ = cmd.MarkFlagRequired("key")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		chainPath := args[0]
		hmacKey, err := readHMACKey(*keyPath)
		if err != nil {
			return fmt.Errorf("read hmac key: %w", err)
		}

		var tsa audit.TSA
		switch {
		case *tsaFile != "" && *tsaURL != "":
			return fmt.Errorf("--tsa-file and --tsa-url are mutually exclusive")
		case *tsaFile != "":
			ft, err := audit.NewFileTSA(*tsaFile, *tsaIssuer)
			if err != nil {
				return fmt.Errorf("file tsa: %w", err)
			}
			tsa = ft
		case *tsaURL != "":
			tsa = &audit.HTTPTSA{URL: *tsaURL}
		default:
			return fmt.Errorf("either --tsa-file or --tsa-url required")
		}

		w, err := audit.NewWriter(chainPath, hmacKey)
		if err != nil {
			return fmt.Errorf("open chain: %w", err)
		}
		defer w.Close()

		entry, err := w.Anchor(tsa)
		if err != nil {
			return fmt.Errorf("anchor: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(),
			"Anchored:\n  sequence:    %d\n  head_digest: %s\n  tsa_issuer:  %s\n",
			entry.Sequence,
			entry.Detail["head_digest"],
			entry.Detail["tsa_issuer"])
		return nil
	}

	cmd.AddCommand(newGenTSAKeyCmd())
	return cmd
}

// newGenTSAKeyCmd is `auspex-audit anchor gen-tsa-key` — convenience
// for minting a FileTSA keypair.
func newGenTSAKeyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gen-tsa-key",
		Short: "Generate a fresh Ed25519 keypair for FileTSA",
	}
	priv := cmd.Flags().String("priv", "tsa.priv.pem", "Private key output path")
	pub := cmd.Flags().String("pub", "tsa.pub.pem", "Public key output path")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if err := audit.GenerateFileTSAKey(*priv, *pub); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "TSA keypair written:\n  priv: %s (0600)\n  pub:  %s (0644)\n",
			*priv, *pub)
		return nil
	}
	return cmd
}
