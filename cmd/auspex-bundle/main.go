// Command auspex-bundle assembles a self-contained, federal-AO-grade
// demo bundle for a completed (or in-progress) engagement.
//
// One run produces a directory shaped like demos/v0.4-ad/eng-2026-0516-ad-v37,
// but built by program instead of by hand: chain.jsonl, audit-verify.txt,
// engagement.json, optionally policy.signed.yaml + key.hex, the rendered
// Markdown + HTML report, a runnable verify.sh, and a MANIFEST.json that
// SHA-256s every other artifact so the recipient can detect tampering of
// the bundle without trusting the source mirror.
//
// Usage:
//
//	auspex-bundle create eng-2026-05-acme \
//	  --store /data/rigrun/auspex/engagements.db \
//	  --audit-root /data/rigrun/auspex/audit \
//	  --audit-key-dir /data/rigrun/auspex/audit-keys \
//	  --policy bench/policies/cybench.signed.yaml \
//	  --out demos/v0.6-cybench/eng-2026-05-acme
//
// Phase 3 demo-bundle automator (operator-readiness layer on top of the
// audit + replay-manifest primitives).
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeranaias/auspex/internal/audit"
	"github.com/jeranaias/auspex/internal/engagement"
	"github.com/jeranaias/auspex/internal/evidence"
	"github.com/jeranaias/auspex/internal/report"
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
		Use:          "auspex-bundle",
		Short:        "Assemble a federal-AO-grade demo bundle for an engagement",
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(newCreateCmd())
	return root
}

// bundleOpts holds every flag-derived input. Flags resolve to absolute
// paths before the run begins so the bundle is reproducible from cwd-
// independent inputs.
type bundleOpts struct {
	engagementID   string
	storePath      string
	auditRoot      string
	auditKeyDir    string
	chainPath      string
	auditKeyPath   string
	policyPath     string
	evidenceRoot   string
	evidenceKeyDir string
	outDir         string
	includeKey     bool
	includePolicy  bool
	generatedBy    string
	skipHTML       bool
	skipMarkdown   bool
}

func newCreateCmd() *cobra.Command {
	var opts bundleOpts
	cmd := &cobra.Command{
		Use:   "create <engagement-id>",
		Short: "Assemble a demo bundle for an engagement",
		Long: strings.TrimSpace(`
Pulls the engagement record, copies the HMAC audit chain, runs
auspex-audit verify, renders the Markdown + HTML reports, optionally
copies the signed policy + audit key, and emits a tamper-evident
MANIFEST.json with SHA-256s of every artifact.

Two modes of supplying the chain + key:

 1. --audit-root + --audit-key-dir (multi-engagement layout, preferred).
    Resolves <root>/<engagement-id>.jsonl + <key-dir>/<engagement-id>.hex.

 2. --chain + --audit-key (explicit paths, useful for migration or
    chains that live outside the standard root).

Defaults:
 - --include-policy on (copies policy.signed.yaml from --policy if set)
 - --include-key OFF (audit keys are sensitive — must be opted into)
`),
		Args: cobra.ExactArgs(1),
	}
	cmd.Flags().StringVar(&opts.storePath, "store", "engagements.db",
		"SQLite engagement store path")
	cmd.Flags().StringVar(&opts.auditRoot, "audit-root", "",
		"Per-engagement audit chain root (chain resolved as <root>/<id>.jsonl)")
	cmd.Flags().StringVar(&opts.auditKeyDir, "audit-key-dir", "",
		"Per-engagement audit key directory (key resolved as <dir>/<id>.hex)")
	cmd.Flags().StringVar(&opts.chainPath, "chain", "",
		"Explicit audit chain JSONL path (overrides --audit-root)")
	cmd.Flags().StringVar(&opts.auditKeyPath, "audit-key", "",
		"Explicit HMAC key file (overrides --audit-key-dir)")
	cmd.Flags().StringVar(&opts.policyPath, "policy", "",
		"Signed signet policy YAML to include in the bundle (optional)")
	cmd.Flags().StringVar(&opts.evidenceRoot, "evidence-root", "evidence",
		"Parent dir for evidence bundles (passed to report builder)")
	cmd.Flags().StringVar(&opts.evidenceKeyDir, "evidence-key-dir", "",
		"Per-engagement evidence-key directory (optional)")
	cmd.Flags().StringVarP(&opts.outDir, "out", "o", "",
		"Output directory for the bundle (required)")
	cmd.Flags().BoolVar(&opts.includeKey, "include-key", false,
		"Copy the audit HMAC key into the bundle (SENSITIVE — recipient gains full verification capability)")
	cmd.Flags().BoolVar(&opts.includePolicy, "include-policy", true,
		"Copy the signed policy file into the bundle")
	cmd.Flags().StringVar(&opts.generatedBy, "by", "",
		"Operator name recorded in report metadata")
	cmd.Flags().BoolVar(&opts.skipHTML, "skip-html", false,
		"Skip HTML report rendering")
	cmd.Flags().BoolVar(&opts.skipMarkdown, "skip-markdown", false,
		"Skip Markdown report rendering")
	_ = cmd.MarkFlagRequired("out")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		opts.engagementID = args[0]
		return runCreate(cmd.Context(), &opts, cmd.OutOrStdout())
	}
	return cmd
}

// runCreate is the bundle-orchestration entry point. It is structured as a
// linear pipeline of steps; every step that produces an artifact appends
// to artifacts so the MANIFEST.json at the end covers the bundle exactly.
func runCreate(ctx context.Context, opts *bundleOpts, w io.Writer) error {
	if err := resolveChainPaths(opts); err != nil {
		return err
	}
	if err := os.MkdirAll(opts.outDir, 0o755); err != nil { //nolint:gosec
		return fmt.Errorf("mkdir %s: %w", opts.outDir, err)
	}

	store, err := engagement.OpenSQLite(opts.storePath, nil)
	if err != nil {
		return fmt.Errorf("open engagement store: %w", err)
	}
	defer store.Close() //nolint:errcheck

	eng, err := store.Get(ctx, opts.engagementID)
	if err != nil {
		return fmt.Errorf("get engagement %s: %w", opts.engagementID, err)
	}
	if eng == nil {
		return fmt.Errorf("engagement %s not found in %s",
			opts.engagementID, opts.storePath)
	}

	keyBytes, err := readHexKey(opts.auditKeyPath)
	if err != nil {
		return fmt.Errorf("read audit key %s: %w", opts.auditKeyPath, err)
	}

	// 1. Verify the chain. We do this BEFORE copying so a tampered chain
	// surfaces a clear error before the bundle dir gets populated.
	verifyResult, err := audit.Verify(opts.chainPath, keyBytes)
	if err != nil {
		return fmt.Errorf("verify chain: %w", err)
	}
	finalHMAC, _ := readFinalHMAC(opts.chainPath)

	// 2. Build the Report (also pulls invocations + findings + flag list).
	buildOpts := report.BuildOptions{
		Store:          store,
		EvidenceRoot:   opts.evidenceRoot,
		GeneratedBy:    opts.generatedBy,
		AuditChainPath: opts.chainPath,
		AuditChainKey:  keyBytes,
	}
	if opts.evidenceKeyDir != "" {
		ekr, eerr := evidence.NewDiskKeyRegistry(opts.evidenceKeyDir)
		if eerr != nil {
			return fmt.Errorf("evidence key registry: %w", eerr)
		}
		buildOpts.EvidenceKeys = ekr
	}
	r, err := report.Build(ctx, opts.engagementID, buildOpts)
	if err != nil {
		return fmt.Errorf("build report: %w", err)
	}

	artifacts := []string{}
	add := func(name string) { artifacts = append(artifacts, name) }

	// 3. Copy chain.jsonl.
	chainOut := filepath.Join(opts.outDir, "chain.jsonl")
	if err := copyFile(opts.chainPath, chainOut, 0o600); err != nil {
		return err
	}
	add("chain.jsonl")

	// 4. audit-verify.txt -- the human-readable verification certificate.
	verifyOut := filepath.Join(opts.outDir, "audit-verify.txt")
	if err := os.WriteFile(verifyOut, []byte(renderVerifyResult(verifyResult, finalHMAC, opts.engagementID)), 0o644); err != nil { //nolint:gosec
		return fmt.Errorf("write audit-verify.txt: %w", err)
	}
	add("audit-verify.txt")

	// 5. engagement.json -- raw engagement record (state, timestamps,
	// policy hash, classification metadata).
	engOut := filepath.Join(opts.outDir, "engagement.json")
	engBytes, err := json.MarshalIndent(eng, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal engagement: %w", err)
	}
	if err := os.WriteFile(engOut, engBytes, 0o644); err != nil { //nolint:gosec
		return fmt.Errorf("write engagement.json: %w", err)
	}
	add("engagement.json")

	// 6. policy.signed.yaml (optional).
	if opts.includePolicy && opts.policyPath != "" {
		polOut := filepath.Join(opts.outDir, "policy.signed.yaml")
		if err := copyFile(opts.policyPath, polOut, 0o644); err != nil {
			return err
		}
		add("policy.signed.yaml")
	}

	// 7. Reports.
	if !opts.skipMarkdown {
		md, err := report.RenderMarkdown(r)
		if err != nil {
			return fmt.Errorf("render markdown report: %w", err)
		}
		if err := os.WriteFile(filepath.Join(opts.outDir, "report.md"), md, 0o644); err != nil { //nolint:gosec
			return fmt.Errorf("write report.md: %w", err)
		}
		add("report.md")
	}
	if !opts.skipHTML {
		h, err := report.RenderHTML(r)
		if err != nil {
			return fmt.Errorf("render html report: %w", err)
		}
		if err := os.WriteFile(filepath.Join(opts.outDir, "report.html"), h, 0o644); err != nil { //nolint:gosec
			return fmt.Errorf("write report.html: %w", err)
		}
		add("report.html")
	}

	// 8. Audit key (optional + sensitive).
	if opts.includeKey {
		keyOut := filepath.Join(opts.outDir, "key.hex")
		if err := copyFile(opts.auditKeyPath, keyOut, 0o600); err != nil {
			return err
		}
		add("key.hex")
	}

	// 9. verify.sh -- runnable re-verification.
	verifySh := renderVerifyScript(opts.engagementID, opts.includeKey)
	verifyShOut := filepath.Join(opts.outDir, "verify.sh")
	if err := os.WriteFile(verifyShOut, []byte(verifySh), 0o755); err != nil { //nolint:gosec
		return fmt.Errorf("write verify.sh: %w", err)
	}
	add("verify.sh")

	// 10. README.md -- the human-facing summary. Always last so it can
	// reference the actual flag-captured list discovered during build.
	readme := renderReadme(opts.engagementID, finalHMAC, eng, r, verifyResult, opts.includeKey)
	readmePath := filepath.Join(opts.outDir, "README.md")
	if err := os.WriteFile(readmePath, []byte(readme), 0o644); err != nil { //nolint:gosec
		return fmt.Errorf("write README.md: %w", err)
	}
	add("README.md")

	// 11. MANIFEST.json -- SHA-256 of every artifact above.
	man, err := buildManifest(opts.outDir, artifacts, opts.engagementID, finalHMAC, verifyResult)
	if err != nil {
		return fmt.Errorf("build manifest: %w", err)
	}
	manBytes, _ := json.MarshalIndent(man, "", "  ")
	if err := os.WriteFile(filepath.Join(opts.outDir, "MANIFEST.json"), manBytes, 0o644); err != nil { //nolint:gosec
		return fmt.Errorf("write MANIFEST.json: %w", err)
	}

	// 12. Friendly summary to stdout.
	fmt.Fprintf(w, "Bundle written to %s\n", opts.outDir)
	fmt.Fprintf(w, "  chain valid:    %v (%d entries)\n", verifyResult.Valid, verifyResult.EntryCount)
	fmt.Fprintf(w, "  flags captured: %d\n", len(r.CapturedFlags))
	fmt.Fprintf(w, "  artifacts:      %d\n", len(artifacts)+1) // +1 for MANIFEST itself
	if !opts.includeKey {
		fmt.Fprintln(w, "  NOTE: audit key NOT bundled. Recipient cannot re-verify HMAC chain.")
		fmt.Fprintln(w, "        Pass --include-key to bundle the key (only for trusted recipients).")
	}
	return nil
}

// resolveChainPaths reconciles the --audit-root + --audit-key-dir layout
// against the explicit --chain + --audit-key flags. Explicit paths win;
// when only the root is given, the chain path follows the per-engagement
// DiskRegistry layout: <root>/<engagementID>/chain.jsonl (with a fallback
// to <root>/<engagementID>.jsonl for legacy single-file chains).
func resolveChainPaths(opts *bundleOpts) error {
	if opts.chainPath == "" {
		if opts.auditRoot == "" {
			return fmt.Errorf("either --chain or --audit-root required")
		}
		nested := filepath.Join(opts.auditRoot, opts.engagementID, "chain.jsonl")
		flat := filepath.Join(opts.auditRoot, opts.engagementID+".jsonl")
		if _, err := os.Stat(nested); err == nil {
			opts.chainPath = nested
		} else if _, err := os.Stat(flat); err == nil {
			opts.chainPath = flat
		} else {
			// Default to the canonical per-engagement layout; the actual
			// open call below will produce a clear file-not-found.
			opts.chainPath = nested
		}
	}
	if opts.auditKeyPath == "" {
		if opts.auditKeyDir == "" {
			return fmt.Errorf("either --audit-key or --audit-key-dir required")
		}
		opts.auditKeyPath = filepath.Join(opts.auditKeyDir, opts.engagementID+".hex")
	}
	abs, err := filepath.Abs(opts.outDir)
	if err == nil {
		opts.outDir = abs
	}
	return nil
}

func readHexKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(data)))
}

// copyFile copies src to dst preserving content; mode is the destination
// permission. We stream rather than ReadFile/WriteFile because chain
// files can run to tens of MB on long engagements.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src) //nolint:gosec
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()                                                       //nolint:errcheck
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode) //nolint:gosec
	if err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	defer out.Close() //nolint:errcheck
	if _, err := io.Copy(out, in); err != nil {
		return fmt.Errorf("copy %s -> %s: %w", src, dst, err)
	}
	return nil
}

func renderVerifyResult(res audit.VerifyResult, finalHMAC, engagementID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "auspex-audit verify\n")
	fmt.Fprintf(&b, "engagement_id:   %s\n", engagementID)
	fmt.Fprintf(&b, "verified_at:     %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "valid:           %v\n", res.Valid)
	fmt.Fprintf(&b, "entries_checked: %d\n", res.EntryCount)
	fmt.Fprintf(&b, "final_hmac:      %s\n", finalHMAC)
	if !res.Valid && res.FirstFailure != nil {
		fmt.Fprintf(&b, "\nFIRST FAILURE\n")
		fmt.Fprintf(&b, "  sequence:  %d\n", res.FirstFailure.Sequence)
		fmt.Fprintf(&b, "  reason:    %v\n", res.FirstFailure.Reason)
		fmt.Fprintf(&b, "  detail:    %s\n", res.FirstFailure.Detail)
	} else {
		fmt.Fprintf(&b, "\nCHAIN VERIFIED — every entry's HMAC matches and the prev_hmac\nlinkage is intact end-to-end.\n")
	}
	return b.String()
}

// renderVerifyScript emits a tiny shell wrapper that re-runs verification.
// Recipients can run it from inside the bundle directory: `./verify.sh`.
// If the key was not bundled, the script prints instructions instead of
// silently failing.
func renderVerifyScript(engagementID string, includeKey bool) string {
	if !includeKey {
		return fmt.Sprintf(`#!/bin/sh
# verify.sh -- engagement %s
#
# The audit HMAC key was NOT bundled. To verify the chain, obtain
# the key file (out-of-band, FIPS-protected channel preferred) and run:
#
#   auspex-audit verify chain.jsonl --key /path/to/%s.hex
#
# The expected verification result is in audit-verify.txt.
echo "audit key not bundled — see this script's header for instructions" >&2
exit 2
`, engagementID, engagementID)
	}
	return fmt.Sprintf(`#!/bin/sh
# verify.sh -- engagement %s
#
# Re-verifies the HMAC audit chain bundled here. Requires auspex-audit
# on $PATH; install via `+"`go install github.com/jeranaias/auspex/cmd/auspex-audit@latest`"+`
set -eu
cd "$(dirname "$0")"
auspex-audit verify chain.jsonl --key key.hex
echo
echo "If the line above said VALID, the chain matches MANIFEST.json's"
echo "chain_final_hmac. Cross-check audit-verify.txt for the captured"
echo "verification certificate."
`, engagementID)
}

// renderReadme produces the human-facing bundle summary. It mirrors the
// structure of demos/v0.4-ad/eng-2026-0516-ad-v37/README.md so AOs and
// federal reviewers see the same shape they have already onboarded to.
func renderReadme(engagementID, finalHMAC string, eng *engagement.Engagement, r *report.Report, res audit.VerifyResult, includeKey bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — auspex demo bundle\n\n", engagementID)

	// Hero capture banner.
	if len(r.CapturedFlags) > 0 {
		fmt.Fprintf(&b, "**Result:** FLAG CAPTURED — %d flag(s) extracted\n", len(r.CapturedFlags))
		for _, f := range r.CapturedFlags {
			fmt.Fprintf(&b, "- `%s` (tool: `%s`)\n", f.Value, f.Tool)
		}
		fmt.Fprintln(&b)
	} else {
		fmt.Fprintln(&b, "**Result:** No flag captured in this engagement.")
		fmt.Fprintln(&b)
	}

	fmt.Fprintf(&b, "**Engagement state:** `%s`\n", eng.State)
	fmt.Fprintf(&b, "**Policy hash:** `%s`\n", r.Engagement.PolicyHash)
	fmt.Fprintf(&b, "**Policy signed by:** `%s`\n", r.Engagement.PolicySignedBy)
	fmt.Fprintf(&b, "**Engagement created:** %s\n", eng.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "**Chain HMAC valid:** %v (sequence %d, final `%s`)\n\n",
		res.Valid, res.EntryCount, finalHMAC)

	if r.AuditChain.TSAAnchorCount > 0 {
		fmt.Fprintf(&b, "**RFC 3161 anchors:** %d (issuer: %s; latest stamp %s)\n\n",
			r.AuditChain.TSAAnchorCount, r.AuditChain.TSAIssuer,
			r.AuditChain.LatestTSAStamp.UTC().Format(time.RFC3339))
	}

	fmt.Fprintln(&b, "## Bundle contents")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Artifact | Purpose |")
	fmt.Fprintln(&b, "|---|---|")
	fmt.Fprintln(&b, "| `MANIFEST.json` | SHA-256 of every other artifact + final HMAC |")
	fmt.Fprintln(&b, "| `chain.jsonl` | Per-engagement HMAC audit chain |")
	fmt.Fprintln(&b, "| `audit-verify.txt` | Certificate of `auspex-audit verify` run at bundle time |")
	fmt.Fprintln(&b, "| `engagement.json` | Engagement record (state machine + policy metadata) |")
	fmt.Fprintln(&b, "| `policy.signed.yaml` | Signed signet policy that authorized this engagement |")
	fmt.Fprintln(&b, "| `report.md` / `report.html` | Federal-grade engagement report |")
	if includeKey {
		fmt.Fprintln(&b, "| `key.hex` | HMAC key (sensitive — protect this file) |")
	} else {
		fmt.Fprintln(&b, "| `key.hex` | NOT bundled (obtain out-of-band to re-verify) |")
	}
	fmt.Fprintln(&b, "| `verify.sh` | Runnable re-verification script |")
	fmt.Fprintln(&b)

	fmt.Fprintln(&b, "## Federal-fit primitives demonstrated")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "- **Tamper-evident audit chain** (NIST AI RMF MEASURE 2.6, GAO-21-519SP Practice)")
	fmt.Fprintln(&b, "- **Operator-signed signet engagement policy** (cryptographic scope, dual-control admissible)")
	fmt.Fprintln(&b, "- **Per-step gate decisions** captured with allow/refuse/escalate outcomes")
	fmt.Fprintln(&b, "- **Evidence bundle hashes** propagate through MANIFEST.json so a tampered post-bundle artifact is detectable without trusting the source mirror")
	if r.AuditChain.TSAAnchorCount > 0 {
		fmt.Fprintln(&b, "- **RFC 3161 timestamp tokens** anchor the chain to an external Time Stamping Authority (FRE 902(13) court admissibility)")
	}

	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "## Reproduction")
	fmt.Fprintln(&b, "")
	if includeKey {
		fmt.Fprintln(&b, "```sh")
		fmt.Fprintln(&b, "./verify.sh        # re-verify the chain HMAC end-to-end")
		fmt.Fprintln(&b, "```")
	} else {
		fmt.Fprintln(&b, "```sh")
		fmt.Fprintln(&b, "# 1. Obtain the audit key file out-of-band (FIPS channel preferred)")
		fmt.Fprintln(&b, "# 2. Run:")
		fmt.Fprintf(&b, "auspex-audit verify chain.jsonl --key /path/to/%s.hex\n", engagementID)
		fmt.Fprintln(&b, "```")
	}
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "Bundle generated by `auspex-bundle create`. See ./MANIFEST.json for")
	fmt.Fprintln(&b, "per-file SHA-256s.")
	return b.String()
}

// BundleManifest is the on-disk shape of MANIFEST.json. It is the bundle's
// own integrity contract: every artifact's SHA-256 is here, plus the
// chain's final HMAC and verify outcome.
type BundleManifest struct {
	SchemaVersion  int               `json:"schema_version"`
	BundleVersion  string            `json:"bundle_version"`
	EngagementID   string            `json:"engagement_id"`
	GeneratedAt    time.Time         `json:"generated_at"`
	ChainValid     bool              `json:"chain_valid"`
	ChainEntries   uint64            `json:"chain_entries"`
	ChainFinalHMAC string            `json:"chain_final_hmac"`
	Artifacts      map[string]string `json:"artifacts"`
}

func buildManifest(outDir string, names []string, engagementID, finalHMAC string, res audit.VerifyResult) (BundleManifest, error) {
	sort.Strings(names)
	artifacts := map[string]string{}
	for _, n := range names {
		path := filepath.Join(outDir, n)
		sum, err := sha256File(path)
		if err != nil {
			return BundleManifest{}, fmt.Errorf("sha256 %s: %w", n, err)
		}
		artifacts[n] = sum
	}
	return BundleManifest{
		SchemaVersion:  1,
		BundleVersion:  Version,
		EngagementID:   engagementID,
		GeneratedAt:    time.Now().UTC(),
		ChainValid:     res.Valid,
		ChainEntries:   uint64(res.EntryCount),
		ChainFinalHMAC: finalHMAC,
		Artifacts:      artifacts,
	}, nil
}

// readFinalHMAC streams chain.jsonl and returns the this_hmac of the
// last entry. The bundle includes this so a recipient can cross-check
// against the operator's independent record without re-running verify.
//
// Returns empty string + nil error if the chain is unreadable so callers
// can degrade gracefully (verify.Valid carries the real failure signal).
func readFinalHMAC(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	var last string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			last = line
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if last == "" {
		return "", nil
	}
	var e struct {
		ThisHMAC string `json:"this_hmac"`
	}
	if err := json.Unmarshal([]byte(last), &e); err != nil {
		return "", err
	}
	return e.ThisHMAC, nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
