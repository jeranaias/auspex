// Command auspex-audit is the operator-facing tool for inspecting and
// verifying engagement audit chains.
//
// Common operations:
//
//	auspex-audit verify <chain.jsonl> --key <hmac-key.hex>
//	auspex-audit head   <chain.jsonl> [-n N]
//	auspex-audit tail   <chain.jsonl> [-n N]
//	auspex-audit gen-key [--out <path>]
//	auspex-audit migrate-shared-to-per-engagement <old.jsonl> \
//	    --key <old-hmac-key.hex> \
//	    --root <new-chain-root> --key-dir <new-key-dir>
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/thornveil-ai/auspex/internal/audit"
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
		Use:          "auspex-audit",
		Short:        "Inspect and verify auspex engagement audit chains",
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(
		newVerifyCmd(),
		newHeadCmd(),
		newTailCmd(),
		newGenKeyCmd(),
		newMigrateCmd(),
		newAnchorCmd(),
	)
	return root
}

func newVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify <chain.jsonl>",
		Short: "Verify HMAC chain integrity end-to-end",
		Args:  cobra.ExactArgs(1),
	}
	keyPath := cmd.Flags().String("key", "", "Hex-encoded HMAC key file")
	_ = cmd.MarkFlagRequired("key")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		key, err := readHMACKey(*keyPath)
		if err != nil {
			return err
		}
		res, err := audit.Verify(args[0], key)
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "Audit chain verification:\n")
		fmt.Fprintf(out, "  rows:       %d\n", res.EntryCount)
		if !res.EarliestEntry.IsZero() {
			fmt.Fprintf(out, "  earliest:   %s\n", res.EarliestEntry.Format("2006-01-02T15:04:05Z"))
			fmt.Fprintf(out, "  latest:     %s\n", res.LatestEntry.Format("2006-01-02T15:04:05Z"))
		}
		if res.Valid {
			fmt.Fprintf(out, "  hmac_chain: VALID\n")
			fmt.Fprintf(out, "\nStatus: VERIFIED\n")
			return nil
		}
		fmt.Fprintf(cmd.OutOrStderr(), "  hmac_chain: FAIL\n")
		if res.FirstFailure != nil {
			fmt.Fprintf(cmd.OutOrStderr(), "  failed at:  sequence %d\n", res.FirstFailure.Sequence)
			fmt.Fprintf(cmd.OutOrStderr(), "  reason:     %v\n", res.FirstFailure.Reason)
			if res.FirstFailure.Detail != "" {
				fmt.Fprintf(cmd.OutOrStderr(), "  detail:     %s\n", res.FirstFailure.Detail)
			}
		}
		return fmt.Errorf("verification failed")
	}
	return cmd
}

func newHeadCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "head <chain.jsonl>",
		Short: "Print the first N entries (default 10)",
		Args:  cobra.ExactArgs(1),
	}
	n := cmd.Flags().IntP("number", "n", 10, "Number of entries to print")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return printEntries(args[0], cmd.OutOrStdout(), *n, false)
	}
	return cmd
}

func newTailCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tail <chain.jsonl>",
		Short: "Print the last N entries (default 10)",
		Args:  cobra.ExactArgs(1),
	}
	n := cmd.Flags().IntP("number", "n", 10, "Number of entries to print")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		return printEntries(args[0], cmd.OutOrStdout(), *n, true)
	}
	return cmd
}

func printEntries(path string, w io.Writer, n int, fromTail bool) error {
	if n <= 0 {
		n = 10
	}
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck

	if !fromTail {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
		count := 0
		for sc.Scan() && count < n {
			if err := pretty(w, sc.Bytes()); err != nil {
				return err
			}
			count++
		}
		return sc.Err()
	}

	// For tail: load all into a ring buffer, print the last n.
	ring := make([][]byte, 0, n)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		if len(ring) < n {
			ring = append(ring, line)
		} else {
			copy(ring, ring[1:])
			ring[len(ring)-1] = line
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	for _, line := range ring {
		if err := pretty(w, line); err != nil {
			return err
		}
	}
	return nil
}

func pretty(w io.Writer, line []byte) error {
	var v any
	if err := json.Unmarshal(line, &v); err != nil {
		// Fall through: print raw.
		_, err := fmt.Fprintln(w, string(line))
		return err
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(out))
	return err
}

func newGenKeyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gen-key",
		Short: "Generate a 32-byte HMAC key (hex-encoded) for engagement chains",
		Long: `Generate a fresh 32-byte HMAC key suitable for an engagement audit chain.

Production keys live in HSM. This command is for dev / CI / test use only.
Output is hex-encoded; one key per line.`,
	}
	out := cmd.Flags().StringP("out", "o", "-", "Output file (- for stdout)")
	force := cmd.Flags().Bool("force", false, "Overwrite existing file")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		hexKey := hex.EncodeToString(key) + "\n"

		if *out == "-" {
			_, err := cmd.OutOrStdout().Write([]byte(hexKey))
			return err
		}
		if !*force {
			if _, err := os.Stat(*out); err == nil {
				return fmt.Errorf("%s already exists; pass --force to overwrite", *out)
			}
		}
		return os.WriteFile(*out, []byte(hexKey), 0o600)
	}
	return cmd
}

func readHMACKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	// Trim whitespace / newlines.
	s := string(data)
	end := len(s)
	for end > 0 && (s[end-1] == '\n' || s[end-1] == '\r' || s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	s = s[:end]
	key, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode hex key in %s: %w", path, err)
	}
	return key, nil
}
