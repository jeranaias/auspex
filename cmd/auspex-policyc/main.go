// Command auspex-policyc parses, validates, lints, and canonicalizes
// auspex engagement policy documents (engagement.yaml).
//
// v0.1 covers the parse/validate/lint/canonicalize pipeline. v0.2 will
// extend with compilation to engagement.signet.yaml (the signet-native
// runtime artifact).
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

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
		newKeygenCmd(),
		newSignCmd(),
		newVerifyCmd(),
		newAmendCmd(),
		newVerifyAmendmentCmd(),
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

		// Compile-options lint runs even when --skip-lint is set: the
		// template warning catches a federally-blocking misconfiguration
		// (every engagement on one chain) that the source-doc lint can't
		// see. Silence with --skip-lint=false has no path here on
		// purpose.
		for _, issue := range policy.LintCompileOptions(opts) {
			fmt.Fprintln(cmd.OutOrStderr(), issue.Error())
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

func newKeygenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate Ed25519 keypair (PKCS8 PEM)",
		Long: `Generate a fresh Ed25519 operator keypair.

Private key written with mode 0600. Use HSM-backed keys for production
deployments; this command is suitable for development and CI use.`,
	}
	privPath := cmd.Flags().String("out-priv", "operator.pem", "Output path for private key")
	pubPath := cmd.Flags().String("out-pub", "operator.pub.pem", "Output path for public key")
	force := cmd.Flags().Bool("force", false, "Overwrite existing files")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		pub, priv, err := policy.GenerateKeypair()
		if err != nil {
			return err
		}
		if err := policy.SavePrivateKey(*privPath, priv, *force); err != nil {
			return err
		}
		if err := policy.SavePublicKey(*pubPath, pub, *force); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "wrote %s (private; mode 0600)\nwrote %s (public)\n",
			*privPath, *pubPath)
		return nil
	}
	return cmd
}

func newSignCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sign <signet-policy>",
		Short: "Sign a compiled engagement.signet.yaml with operator key",
		Long: `Sign a compiled signet policy with an Ed25519 operator key.

The signature covers the canonical form of the policy with signature
fields stripped, so re-signing requires the same key over the same
substantive content.`,
		Args: cobra.ExactArgs(1),
	}
	keyPath := cmd.Flags().String("key", "", "Operator private key (PKCS8 PEM)")
	signedBy := cmd.Flags().String("signed-by", "", "Operator identifier (e.g., user-jmorgan)")
	allowResign := cmd.Flags().Bool("allow-resign", false, "Replace existing signature")
	output := cmd.Flags().StringP("output", "o", "-", "Output path (- for stdout)")
	_ = cmd.MarkFlagRequired("key")
	_ = cmd.MarkFlagRequired("signed-by")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0]) //nolint:gosec
		if err != nil {
			return err
		}
		var p policy.SignetPolicy
		if err := yamlUnmarshalSignet(data, &p); err != nil {
			return fmt.Errorf("parse policy: %w", err)
		}

		priv, err := policy.LoadPrivateKey(*keyPath)
		if err != nil {
			return err
		}

		if err := policy.Sign(&p, priv, policy.SignOptions{
			SignedBy:    *signedBy,
			AllowResign: *allowResign,
		}); err != nil {
			return err
		}

		signed, err := policy.CanonicalSignetPolicy(&p)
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
		_, err = w.Write(signed)
		return err
	}
	return cmd
}

func newVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify <signet-policy>",
		Short: "Verify the operator signature on a signed signet policy",
		Args:  cobra.ExactArgs(1),
	}
	keyPath := cmd.Flags().String("key", "", "Operator public key (PKIX PEM)")
	_ = cmd.MarkFlagRequired("key")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0]) //nolint:gosec
		if err != nil {
			return err
		}
		var p policy.SignetPolicy
		if err := yamlUnmarshalSignet(data, &p); err != nil {
			return fmt.Errorf("parse policy: %w", err)
		}

		pub, err := policy.LoadPublicKey(*keyPath)
		if err != nil {
			return err
		}

		if err := policy.Verify(&p, pub); err != nil {
			fmt.Fprintf(cmd.OutOrStderr(), "verification FAILED: %v\n", err)
			return fmt.Errorf("verify failed")
		}
		fmt.Fprintf(cmd.OutOrStdout(),
			"signature: VALID\nsigned_by: %s\nsigned_at: %s\nengagement: %s\n",
			p.SignedBy, p.SignedAt.Format("2006-01-02T15:04:05Z"), p.EngagementID)
		return nil
	}
	return cmd
}

// yamlUnmarshalSignet decodes a signet policy YAML into a SignetPolicy struct.
//
// SignetCheck.Config is decoded as map[string]any since each check has its own
// config shape; verify operations only need the structural data, not typed
// access.
func yamlUnmarshalSignet(data []byte, out *policy.SignetPolicy) error {
	type rawCheck struct {
		Check  string         `yaml:"check"`
		Config map[string]any `yaml:"config,omitempty"`
	}
	type rawPolicy struct {
		SchemaVersion int                  `yaml:"schema_version"`
		EngagementID  string               `yaml:"engagement_id"`
		Signature     string               `yaml:"signature"`
		SignedBy      string               `yaml:"signed_by"`
		SignedAt      time.Time            `yaml:"signed_at"`
		Pipeline      []rawCheck           `yaml:"pipeline"`
		Audit         policy.AuditConfig   `yaml:"audit"`
	}
	var raw rawPolicy
	if err := yamlDecodeStrict(data, &raw); err != nil {
		return err
	}
	out.SchemaVersion = raw.SchemaVersion
	out.EngagementID = raw.EngagementID
	out.Signature = raw.Signature
	out.SignedBy = raw.SignedBy
	out.SignedAt = raw.SignedAt
	out.Audit = raw.Audit
	out.Pipeline = make([]policy.SignetCheck, len(raw.Pipeline))
	for i, c := range raw.Pipeline {
		// Avoid the typed-nil-interface trap: assigning a nil map[string]any
		// to an `any` field produces a non-nil interface (typed nil), which
		// defeats yaml's omitempty. Use untyped nil for empty configs.
		var cfg any
		if len(c.Config) > 0 {
			cfg = c.Config
		}
		out.Pipeline[i] = policy.SignetCheck{Check: c.Check, Config: cfg}
	}
	return nil
}

func yamlDecodeStrict(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(out)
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
