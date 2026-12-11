// Command auspex-agent runs an engagement goal through the
// Strategist -> Auspex Runner -> Mercury chain.
//
// One binary, one entry point: `auspex-agent run`. The CLI loads
// the engagement (state + signed policy), instantiates the gate,
// resolves the wrapper registry, wires Strategist (LLM-backed)
// into a Runner with audit + HITL hooks, executes the loop, and
// hands the resulting Outcome to Mercury for narrative
// generation. The final Report (engagement data + Mercury
// narrative) is written to disk in Markdown.
//
// Streams progress to stdout via the Runner.Events channel so an
// operator watching the terminal sees plan_proposed /
// step_allowed / step_refused / executed / outcome events as they
// happen.
//
// Usage:
//
//	auspex-agent run \
//	    --engagement eng-2026-0517-acme \
//	    --goal "Discover public-facing services on customer infrastructure" \
//	    --policy engagement.signet.yaml \
//	    --operator-pubkey op.pub.pem \
//	    --store engagements.db \
//	    --audit-root /var/lib/auspex/chains \
//	    --audit-key-dir /etc/auspex/keys \
//	    --rigrun-url https://rigrun.local:8443 \
//	    --rigrun-token $RIGRUN_TOKEN \
//	    --output report.md
//
// For development / CI, --rigrun-stub-file replaces the rigrun
// HTTP client with a deterministic stub reading scripted JSON
// responses from disk.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/thornveil-ai/auspex/internal/agent"
	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/cleanup"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/evidence"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/policy"
	"github.com/thornveil-ai/auspex/internal/report"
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
		Use:          "auspex-agent",
		Short:        "Drive an engagement goal through Strategist + Runner + Mercury",
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(newRunCmd())
	return root
}

func newRunCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run an agent loop against an engagement",
	}

	engagementID := cmd.Flags().String("engagement", "", "Engagement ID (must exist in --store and be active or amendment_pending)")
	goal := cmd.Flags().String("goal", "", "Operator goal in free-form English")
	policyPath := cmd.Flags().String("policy", "", "Signed engagement.signet.yaml path")
	operatorPub := cmd.Flags().String("operator-pubkey", "", "Operator public key (PKIX PEM) for verifying the signed policy")
	storePath := cmd.Flags().String("store", "engagements.db", "SQLite engagement store path")

	auditRoot := cmd.Flags().String("audit-root", "", "Per-engagement audit chain root (production)")
	auditKeyDir := cmd.Flags().String("audit-key-dir", "", "Per-engagement audit HMAC key dir (production)")
	auditPath := cmd.Flags().String("audit", "", "Legacy: shared audit chain JSONL")
	auditKeyPath := cmd.Flags().String("audit-key", "", "Legacy: shared audit HMAC key (hex file)")

	evidenceRoot := cmd.Flags().String("evidence-root", "evidence", "Parent dir for evidence bundles")
	evidenceKeyDir := cmd.Flags().String("evidence-key-dir", "", "Per-engagement evidence-bundle encryption keys")

	rigrunURL := cmd.Flags().String("rigrun-url", "", "rigrun router URL for LLM calls")
	rigrunToken := cmd.Flags().String("rigrun-token", "", "rigrun bearer token (also via $RIGRUN_TOKEN)")
	rigrunStub := cmd.Flags().String("rigrun-stub-file", "", "DEV: path to JSON file of scripted Strategist+Mercury responses (round-robin)")

	output := cmd.Flags().StringP("output", "o", "report.md", "Output Markdown report path")
	maxReplans := cmd.Flags().Int("max-replans", 3, "Maximum re-plan attempts before escalating")

	_ = cmd.MarkFlagRequired("engagement")
	_ = cmd.MarkFlagRequired("goal")
	_ = cmd.MarkFlagRequired("policy")
	_ = cmd.MarkFlagRequired("operator-pubkey")

	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		ctx := context.Background()

		// 1. Load + verify the signed policy.
		operatorPubKey, err := policy.LoadPublicKey(*operatorPub)
		if err != nil {
			return fmt.Errorf("load operator pubkey: %w", err)
		}
		gateInst, err := gate.Open(*policyPath, ed25519.PublicKey(operatorPubKey))
		if err != nil {
			return fmt.Errorf("open gate: %w", err)
		}

		// 2. Audit registry (per-engagement preferred).
		auditReg, err := buildAuditRegistry(*auditRoot, *auditKeyDir, *auditPath, *auditKeyPath)
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		defer auditReg.Close()

		// 3. Engagement store.
		store, err := engagement.OpenSQLite(*storePath, auditReg)
		if err != nil {
			return fmt.Errorf("open engagement store: %w", err)
		}
		defer store.Close() //nolint:errcheck

		eng, err := store.Get(ctx, *engagementID)
		if errors.Is(err, engagement.ErrNotFound) {
			return fmt.Errorf("engagement %s not found in store", *engagementID)
		}
		if err != nil {
			return fmt.Errorf("get engagement: %w", err)
		}
		switch eng.State {
		case engagement.StateActive, engagement.StateAmendmentPending:
			// OK
		default:
			return fmt.Errorf("engagement is %s; runner requires active or amendment_pending", eng.State)
		}

		// 4. Wrapper registry (mirrors auspex-control; the gate's
		//    AmendmentInFlight + AmendmentAuthority checks rely on
		//    the loaded policy's receipts which gate.Open already
		//    consumed).
		wrappers := wrapper.NewRegistry()
		_ = wrappers.Register(wrapper.SyntheticReconWrapper{})
		_ = wrappers.Register(wrapper.PortScanWrapper{})
		_ = wrappers.Register(wrapper.NmapWrapper{})
		_ = wrappers.Register(wrapper.HttpxWrapper{})
		_ = wrappers.Register(wrapper.MasscanWrapper{})
		_ = wrappers.Register(wrapper.SubfinderWrapper{})
		_ = wrappers.Register(wrapper.GowitnessWrapper{})
		_ = wrappers.Register(wrapper.NucleiWrapper{})
		_ = wrappers.Register(wrapper.FfufWrapper{})
		_ = wrappers.Register(wrapper.SliverWrapper{})
		_ = wrappers.Register(wrapper.ShellExecWrapper{})
		_ = wrappers.Register(wrapper.PwntoolsExecWrapper{})

		// 5. Cleanup verifier registry: implant_no_callback for
		//    Sliver-produced sessions. The CLI does not require a
		//    live sliver-server; the FixedSessionLister stub returns
		//    an empty session list so engagement close succeeds even
		//    if no Sliver step ran.
		cleanupVerifiers := cleanup.NewVerifierRegistry()
		_ = cleanupVerifiers.RegisterImplantNoCallback(&cleanup.FixedSessionLister{}, 0)
		store.SetCleanupVerifiers(cleanupVerifiers)

		// 6. LLM client: rigrun HTTP or scripted stub.
		llmClient, err := buildLLMClient(*rigrunURL, *rigrunToken, *rigrunStub)
		if err != nil {
			return fmt.Errorf("llm client: %w", err)
		}

		// 7. Wire Strategist + Runner + Mercury.
		strategist := &agent.Strategist{Client: llmClient}
		mercury := &agent.Mercury{Client: llmClient}

		eventsCh := make(chan agent.RunEvent, 64)
		runner := &agent.Runner{
			Strategist:          strategist,
			Gate:                gateInst,
			Wrappers:            wrappers,
			AuditRegistry:       auditReg,
			Events:              eventsCh,
			EngagementID:        eng.ID,
			Caller:              "auspex-agent",
			Classification:      "", // engagement record drives this; left empty for the gate's defaults
			AmendmentPending:    eng.State == engagement.StateAmendmentPending,
			AmendmentProposedAt: eng.StateChangedAt,
			MaxReplans:          *maxReplans,
		}

		// Stream events to stdout while the runner is going. Writer
		// stops when the channel is closed, which we do after the
		// runner returns.
		streamDone := make(chan struct{})
		go func() {
			streamEventsToStdout(cmd.OutOrStdout(), eventsCh)
			close(streamDone)
		}()

		fmt.Fprintf(cmd.OutOrStderr(), "auspex-agent v%s\n  engagement: %s\n  goal: %s\n\n",
			Version, eng.ID, *goal)

		outcome, err := runner.Run(ctx, *goal)
		close(eventsCh)
		<-streamDone

		if err != nil {
			return fmt.Errorf("runner: %w", err)
		}

		// 8. Mercury writes the narrative.
		repBuilt, err := buildReport(ctx, store, eng, auditReg, *evidenceRoot, *evidenceKeyDir)
		if err != nil {
			return fmt.Errorf("report build: %w", err)
		}
		mercuryInput := agent.MercuryInput{
			EngagementID:  eng.ID,
			Goal:          *goal,
			Outcome:       outcome,
			Findings:      repBuilt.Findings,
			GateActivity:  repBuilt.GateActivity,
			StateTimeline: repBuilt.StateTimeline,
			Invocations:   repBuilt.Invocations,
		}
		narrative, err := mercury.Compose(ctx, mercuryInput)
		if err != nil {
			fmt.Fprintf(cmd.OutOrStderr(), "warn: mercury narrative skipped: %v\n", err)
		} else {
			repBuilt.Narrative = narrative
		}

		// 9. Render Markdown to disk.
		md, err := report.RenderMarkdown(repBuilt)
		if err != nil {
			return fmt.Errorf("render markdown: %w", err)
		}
		if err := os.WriteFile(*output, md, 0o640); err != nil {
			return fmt.Errorf("write %s: %w", *output, err)
		}
		fmt.Fprintf(cmd.OutOrStderr(), "\nReport written: %s (%d bytes)\n", *output, len(md))

		// 10. Exit code reflects escalation: zero when the runner
		//     completed normally, 2 when it bailed to operator
		//     attention. Test plumbing distinguishes happy path
		//     from "the engagement needed a human."
		if outcome.EscalatedToOperator {
			fmt.Fprintf(cmd.OutOrStderr(), "ESCALATED: %s\n", outcome.EscalationReason)
			os.Exit(2)
		}
		return nil
	}
	return cmd
}

// streamEventsToStdout consumes the runner's event channel and
// writes a one-line summary per event to w until the channel
// closes.
func streamEventsToStdout(w io.Writer, ch <-chan agent.RunEvent) {
	for e := range ch {
		fmt.Fprintf(w, "[%s] %s",
			e.Timestamp.Format("15:04:05"), e.Kind)
		if e.StepID != "" {
			fmt.Fprintf(w, " step=%s tool=%s target=%s", e.StepID, e.Tool, e.Target)
		}
		if e.Reason != "" {
			fmt.Fprintf(w, " reason=%s", e.Reason)
		}
		if e.PlanID != "" {
			fmt.Fprintf(w, " plan=%s", e.PlanID)
		}
		if e.Detail != "" {
			fmt.Fprintf(w, " detail=%q", truncate(e.Detail, 80))
		}
		fmt.Fprintln(w)
	}
}

// buildAuditRegistry replicates the auspex-control flag logic so
// the agent CLI accepts the same audit-chain configuration shapes.
func buildAuditRegistry(auditRoot, auditKeyDir, auditPath, auditKeyPath string) (audit.Registry, error) {
	perEngagement := auditRoot != "" || auditKeyDir != ""
	shared := auditPath != "" || auditKeyPath != ""
	if perEngagement && shared {
		return nil, fmt.Errorf("per-engagement and shared audit modes are mutually exclusive")
	}
	if perEngagement {
		if auditRoot == "" || auditKeyDir == "" {
			return nil, fmt.Errorf("--audit-root and --audit-key-dir must both be set")
		}
		return audit.NewDiskRegistry(auditRoot, auditKeyDir)
	}
	if !shared {
		return nil, fmt.Errorf("audit configuration required: --audit-root + --audit-key-dir OR --audit + --audit-key")
	}
	if auditPath == "" || auditKeyPath == "" {
		return nil, fmt.Errorf("shared mode requires both --audit and --audit-key")
	}
	keyData, err := os.ReadFile(auditKeyPath) //nolint:gosec
	if err != nil {
		return nil, err
	}
	key, err := decodeHexBytes(strings.TrimSpace(string(keyData)))
	if err != nil {
		return nil, fmt.Errorf("audit key decode: %w", err)
	}
	w, err := audit.NewWriter(auditPath, key)
	if err != nil {
		return nil, err
	}
	return audit.NewSharedRegistry(w), nil
}

// buildLLMClient picks rigrun HTTP or scripted stub based on flags
// and the $RIGRUN_TOKEN env var.
func buildLLMClient(rigrunURL, rigrunToken, stubFile string) (llm.Client, error) {
	if stubFile != "" {
		data, err := os.ReadFile(stubFile) //nolint:gosec
		if err != nil {
			return nil, fmt.Errorf("read stub file: %w", err)
		}
		var responses []llm.Response
		if err := json.Unmarshal(data, &responses); err != nil {
			return nil, fmt.Errorf("parse stub file: %w", err)
		}
		return &llm.StubClient{Responses: responses}, nil
	}
	if rigrunURL == "" {
		return nil, fmt.Errorf("either --rigrun-url or --rigrun-stub-file required")
	}
	token := rigrunToken
	if token == "" {
		token = os.Getenv("RIGRUN_TOKEN")
	}
	return llm.NewHTTPClient(rigrunURL, token), nil
}

// buildReport assembles a report.Report for Mercury input + final
// rendering. Reuses the existing report.Build pipeline.
func buildReport(ctx context.Context, store *engagement.SQLiteStore, eng *engagement.Engagement, auditReg audit.Registry, evidenceRoot, evidenceKeyDir string) (*report.Report, error) {
	opts := report.BuildOptions{
		Store:         store,
		AuditRegistry: auditReg,
		EvidenceRoot:  evidenceRoot,
		GeneratedBy:   "auspex-agent",
	}
	if evidenceKeyDir != "" {
		ekr, err := evidence.NewDiskKeyRegistry(evidenceKeyDir)
		if err != nil {
			return nil, fmt.Errorf("evidence key registry: %w", err)
		}
		opts.EvidenceKeys = ekr
	}
	return report.Build(ctx, eng.ID, opts)
}

// --- helpers ---

func decodeHexBytes(s string) ([]byte, error) {
	out := make([]byte, len(s)/2)
	if _, err := fmt.Sscanf(s, "%x", &out); err != nil {
		return nil, err
	}
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// init silences the default log output on stdout (we use stderr
// for human-readable progress + structured events on stdout).
func init() {
	log.SetOutput(os.Stderr)
	_ = time.Now // silence unused-import false-positive when refactor empties this file
}
