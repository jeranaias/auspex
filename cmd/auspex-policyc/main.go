// Command auspex-policyc parses, validates, lints, and canonicalizes
// auspex engagement policy documents (engagement.yaml).
//
// v0.1 covers the parse/validate/lint/canonicalize pipeline. v0.2 will
// extend with compilation to engagement.signet.yaml (the signet-native
// runtime artifact).
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/jeranaias/auspex/internal/policy"
)

// Version is set by the build at link time.
var Version = "v0.1.0-dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		// Cobra has already printed the error.
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "auspex-policyc",
		Short: "Compiler for auspex engagement policy documents",
		Long: `auspex-policyc parses, validates, lints, and canonicalizes auspex
engagement policy documents.

The schema is documented in docs/02-SCOPE-AS-CODE.md.`,
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(
		newValidateCmd(),
		newLintCmd(),
		newCanonicalCmd(),
		newHashCmd(),
		newCheckCmd(),
		newCompileCmd(),
	)
	return root
}

func newValidateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate <file>",
		Short: "Parse and validate an engagement policy",
		Long: `Parse an engagement policy and run schema validation (required fields,
type constraints, enum membership). Exits non-zero on validation failure.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := policy.ParseFile(args[0])
			if err != nil {
				return err
			}
			if errs := policy.Validate(doc); errs.HasErrors() {
				fmt.Fprintln(cmd.OutOrStderr(), errs.Error())
				return fmt.Errorf("validation failed")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s: validation OK\n", args[0])
			return nil
		},
	}
}

func newLintCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lint <file>",
		Short: "Run cross-field consistency checks against a policy",
		Long: `Lint runs cross-field rules: time ordering, scope overlap,
HITL approver shape, classification consistency, retention windows,
red lines presence, etc.

Lint assumes Validate has already passed. Use 'check' for both.`,
		Args: cobra.ExactArgs(1),
	}
	warningsAreErrors := cmd.Flags().Bool("warnings-as-errors", false, "Treat lint warnings as failures")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		doc, err := policy.ParseFile(args[0])
		if err != nil {
			return err
		}
		issues := policy.Lint(doc)
		writeIssues(cmd.OutOrStdout(), issues)
		if issues.HasErrors() {
			return fmt.Errorf("lint failed: %d errors", countSeverity(issues, policy.LintError))
		}
		if *warningsAreErrors && issues.HasWarnings() {
			return fmt.Errorf("lint failed under --warnings-as-errors: %d warnings",
				countSeverity(issues, policy.LintWarning))
		}
		if !issues.HasErrors() && !issues.HasWarnings() {
			fmt.Fprintf(cmd.OutOrStdout(), "%s: lint clean\n", args[0])
		}
		return nil
	}
	return cmd
}

func newCanonicalCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "canonical <file>",
		Short: "Emit canonical YAML form of a policy",
		Long: `Emit the canonical YAML serialization of a policy document.

The canonical form is suitable for hash computation and signing.
Round-trip is identity: canonical(parse(canonical(x))) = canonical(x).`,
		Args: cobra.ExactArgs(1),
	}
	output := cmd.Flags().StringP("output", "o", "-", "Output file (- for stdout)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		doc, err := policy.ParseFile(args[0])
		if err != nil {
			return err
		}
		canon, err := policy.Canonical(doc)
		if err != nil {
			return err
		}
		var w io.Writer
		if *output == "-" {
			w = cmd.OutOrStdout()
		} else {
			f, err := os.Create(*output) //nolint:gosec // operator-supplied output path
			if err != nil {
				return err
			}
			defer f.Close() //nolint:errcheck
			w = f
		}
		if _, err := w.Write(canon); err != nil {
			return err
		}
		return nil
	}
	return cmd
}

func newHashCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "hash <file>",
		Short: "Print canonical SHA-256 hash of a policy",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			doc, err := policy.ParseFile(args[0])
			if err != nil {
				return err
			}
			h, err := policy.CanonicalHash(doc)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), h)
			return nil
		},
	}
}

// newCheckCmd runs validate + lint + canonical hash; the typical pre-commit gate.
func newCheckCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check <file>",
		Short: "Run validate + lint + canonical hash (pre-commit gate)",
		Args:  cobra.ExactArgs(1),
	}
	warningsAreErrors := cmd.Flags().Bool("warnings-as-errors", false, "Treat lint warnings as failures")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		doc, err := policy.ParseFile(args[0])
		if err != nil {
			return err
		}

		out := cmd.OutOrStdout()

		valErrs := policy.Validate(doc)
		if valErrs.HasErrors() {
			fmt.Fprintln(cmd.OutOrStderr(), valErrs.Error())
			return fmt.Errorf("validation failed")
		}
		fmt.Fprintf(out, "  validate: OK\n")

		issues := policy.Lint(doc)
		writeIssues(out, issues)
		if issues.HasErrors() {
			return fmt.Errorf("lint failed")
		}
		if *warningsAreErrors && issues.HasWarnings() {
			return fmt.Errorf("lint failed under --warnings-as-errors")
		}
		if !issues.HasWarnings() {
			fmt.Fprintf(out, "  lint:     OK\n")
		}

		h, err := policy.CanonicalHash(doc)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "  hash:     %s\n", h)

		return nil
	}
	return cmd
}

func newCompileCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "compile <file>",
		Short: "Compile engagement.yaml → engagement.signet.yaml (v0.2)",
		Long: `Compile a validated engagement policy into the signet-native
runtime artifact.

The compile pipeline runs validate + lint + transform; refuses on any
validation or lint error. Output is unsigned; use 'sign' (v0.3) to
attach an operator commitment receipt.`,
		Args: cobra.ExactArgs(1),
	}
	output := cmd.Flags().StringP("output", "o", "-", "Output file (- for stdout)")
	ledgerTmpl := cmd.Flags().String("ledger-path-template", "",
		"Template for AuditConfig.LedgerPath ({id} substituted); empty = default")
	hmacTmpl := cmd.Flags().String("hmac-key-ref-template", "",
		"Template for AuditConfig.HMACKeyRef ({id} substituted); empty = default")
	skipLint := cmd.Flags().Bool("skip-lint", false,
		"Skip lint phase (validation still runs)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		doc, err := policy.ParseFile(args[0])
		if err != nil {
			return err
		}

		if errs := policy.Validate(doc); errs.HasErrors() {
			fmt.Fprintln(cmd.OutOrStderr(), errs.Error())
			return fmt.Errorf("validation failed")
		}

		if !*skipLint {
			issues := policy.Lint(doc)
			if issues.HasErrors() {
				writeIssues(cmd.OutOrStderr(), issues)
				return fmt.Errorf("lint failed")
			}
		}

		opts := policy.DefaultCompileOptions()
		if *ledgerTmpl != "" {
			opts.LedgerPathTemplate = *ledgerTmpl
		}
		if *hmacTmpl != "" {
			opts.HMACKeyRefTemplate = *hmacTmpl
		}

		compiled, err := policy.Compile(doc, opts)
		if err != nil {
			return err
		}

		out, err := policy.CanonicalSignetPolicy(compiled)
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
		return nil
	}
	return cmd
}

func writeIssues(w io.Writer, issues policy.LintIssues) {
	for _, i := range issues {
		fmt.Fprintln(w, i.Error())
	}
}

func countSeverity(issues policy.LintIssues, sev policy.LintSeverity) int {
	n := 0
	for _, i := range issues {
		if i.Severity == sev {
			n++
		}
	}
	return n
}
