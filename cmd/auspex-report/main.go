// Command auspex-report generates a federal-grade engagement report.
//
// Reads engagement state, audit chain, and evidence bundles, produces
// a structured Report, and renders to Markdown or self-contained HTML.
// PDF can be produced from either via pandoc/weasyprint as a separate
// concern.
//
// Usage:
//
//	auspex-report generate eng-2026-0517-acme \
//	    --store engagements.db \
//	    --audit chain.jsonl --audit-key audit.hex \
//	    --evidence-root ./evidence \
//	    --format html \
//	    --output report.html
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/evidence"
	"github.com/thornveil-ai/auspex/internal/report"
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
		Use:          "auspex-report",
		Short:        "Generate engagement reports from auspex state",
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(newGenerateCmd())
	return root
}

func newGenerateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "generate <engagement-id>",
		Short: "Generate a report for an engagement",
		Args:  cobra.ExactArgs(1),
	}
	storePath := cmd.Flags().String("store", "engagements.db", "SQLite engagement store")
	auditPath := cmd.Flags().String("audit", "", "Audit chain JSONL path")
	auditKeyPath := cmd.Flags().String("audit-key", "",
		"Hex HMAC key file (required when --audit set)")
	evidenceRoot := cmd.Flags().String("evidence-root", "evidence",
		"Parent directory for evidence bundles")
	evidenceKeyDir := cmd.Flags().String("evidence-key-dir", "",
		"Per-engagement evidence-key directory; required to decrypt "+
			"AES-GCM-encrypted bundles")
	format := cmd.Flags().String("format", "markdown",
		"Output format: markdown | html")
	output := cmd.Flags().StringP("output", "o", "-", "Output file (- for stdout)")
	generatedBy := cmd.Flags().String("by", "",
		"Operator generating the report (recorded in metadata)")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		engagementID := args[0]

		store, err := engagement.OpenSQLite(*storePath, nil)
		if err != nil {
			return fmt.Errorf("open store: %w", err)
		}
		defer store.Close() //nolint:errcheck

		opts := report.BuildOptions{
			Store:        store,
			EvidenceRoot: *evidenceRoot,
			GeneratedBy:  *generatedBy,
		}
		if *auditPath != "" {
			if *auditKeyPath == "" {
				return fmt.Errorf("--audit set without --audit-key")
			}
			key, err := readHexKey(*auditKeyPath)
			if err != nil {
				return err
			}
			opts.AuditChainPath = *auditPath
			opts.AuditChainKey = key
		}
		if *evidenceKeyDir != "" {
			ekr, err := evidence.NewDiskKeyRegistry(*evidenceKeyDir)
			if err != nil {
				return fmt.Errorf("evidence key registry: %w", err)
			}
			opts.EvidenceKeys = ekr
		}

		r, err := report.Build(context.Background(), engagementID, opts)
		if err != nil {
			return err
		}

		var data []byte
		switch strings.ToLower(*format) {
		case "markdown", "md":
			data, err = report.RenderMarkdown(r)
		case "html":
			data, err = report.RenderHTML(r)
		default:
			return fmt.Errorf("unknown format %q (markdown | html)", *format)
		}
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

func readHexKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(data)))
}
