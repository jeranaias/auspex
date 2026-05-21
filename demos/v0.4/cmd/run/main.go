// Command run is the v0.4 e2e demo. Same shape as v0.3 but with
// a real LLM-driven Strategist instead of the deterministic stub.
//
// LLM endpoint selection via env vars (cost-controlled by default):
//
//	AUSPEX_DEMO_LLM=stub         -- (default) use the v0.3
//	                                 deterministic demoStrategist.
//	                                 Zero API cost, zero token use.
//
//	AUSPEX_DEMO_LLM=anthropic    -- use the real Anthropic adapter
//	                                 (claude-sonnet-4-6 default).
//	                                 Requires ANTHROPIC_API_KEY env var.
//	                                 Costs ~$0.01-0.10 per run.
//
//	AUSPEX_DEMO_LLM=vllm         -- (planned) use rigrun-served Gemma 4
//	                                 via internal/llm/vllm_client.go.
//	                                 Requires AUSPEX_LLM_ENDPOINT.
//	                                 NOT WIRED YET -- v0.4 PR 8.x.
//
// Override the Anthropic model with AUSPEX_ANTHROPIC_MODEL:
//
//	AUSPEX_ANTHROPIC_MODEL=claude-opus-4-7  -- ceiling-comparison runs.
//
// Status: v0.4 SCAFFOLD. Defaults to stub (matches v0.3 behavior)
// so this runs zero-cost in CI and on developer workstations.
// Live LLM runs require explicit opt-in via AUSPEX_DEMO_LLM=anthropic.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/thornveil-ai/auspex/internal/agent"
	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/policy"
	"github.com/thornveil-ai/auspex/internal/replay"
	"github.com/thornveil-ai/auspex/internal/report"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "demo failed: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	timestamp := time.Now().UTC().Format("20060102-150405")
	outRoot := filepath.Join("demos", "v0.4", "output", "run-"+timestamp)
	if err := os.MkdirAll(outRoot, 0o755); err != nil { //nolint:gosec
		return fmt.Errorf("mkdir output: %w", err)
	}

	logf := func(s string, args ...any) {
		fmt.Printf("[demo-v0.4] "+s+"\n", args...)
	}
	logf("output: %s", outRoot)

	// --- 0. Determine LLM mode ---

	mode := os.Getenv("AUSPEX_DEMO_LLM")
	if mode == "" {
		mode = "stub"
	}
	logf("LLM mode: %s", mode)

	// --- 1. Policy compile + sign ---

	pub, priv := fixedKeypair()
	// Reuse v0.3 lab policy. Both demos hit the same lab targets.
	policyPath := filepath.Join("demos", "v0.3", "policy.yaml")
	doc, err := policy.ParseFile(policyPath)
	if err != nil {
		return fmt.Errorf("ParseFile: %w", err)
	}
	if errs := policy.Validate(doc); errs.HasErrors() {
		return fmt.Errorf("Validate: %v", errs)
	}
	compiled, err := policy.Compile(doc, policy.DefaultCompileOptions())
	if err != nil {
		return fmt.Errorf("Compile: %w", err)
	}
	if err := policy.Sign(compiled, priv, policy.SignOptions{
		SignedBy: "user-demo-praetor",
		SignedAt: time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC),
	}); err != nil {
		return fmt.Errorf("Sign: %w", err)
	}
	if err := policy.Verify(compiled, pub); err != nil {
		return fmt.Errorf("Verify: %w", err)
	}
	signedBytes, err := policy.CanonicalSignetPolicy(compiled)
	if err != nil {
		return fmt.Errorf("CanonicalSignetPolicy: %w", err)
	}
	signedPath := filepath.Join(outRoot, "policy.signed.yaml")
	if err := os.WriteFile(signedPath, signedBytes, 0o600); err != nil {
		return fmt.Errorf("write signed policy: %w", err)
	}
	logf("policy signed: %s (engagement=%s)", signedPath, compiled.EngagementID)

	// --- 2. Gate from signed policy ---

	g, err := gate.Open(signedPath, pub)
	if err != nil {
		return fmt.Errorf("gate.Open: %w", err)
	}
	logf("gate ready: %d checks", g.CheckCount())

	// --- 3. Audit registry ---

	chainRoot := filepath.Join(outRoot, "audit", "chains")
	keyDir := filepath.Join(outRoot, "audit", "keys")
	auditReg, err := audit.NewDiskRegistry(chainRoot, keyDir)
	if err != nil {
		return fmt.Errorf("audit.NewDiskRegistry: %w", err)
	}
	defer auditReg.Close()

	// --- 4. Wrapper registry ---

	wreg := wrapper.NewRegistry()
	if err := wreg.Register(wrapper.SyntheticReconWrapper{}); err != nil {
		return err
	}
	if err := wreg.Register(wrapper.PortScanWrapper{}); err != nil {
		return err
	}
	if err := wreg.Register(wrapper.HttpxWrapper{}); err != nil {
		return err
	}
	logf("wrappers registered: synthetic_recon, tcp_portscan, httpx")

	// --- 5. Strategist construction (mode-dependent) ---

	var strat agent.Agent
	var llmDescription string
	switch mode {
	case "stub":
		strat = &demoStrategistStub{plans: demoCannedPlans(compiled.EngagementID)}
		llmDescription = "deterministic-stub (zero-cost, matches v0.3 behavior)"
	case "anthropic":
		c, err := llm.AnthropicClientFromEnv()
		if err != nil {
			return fmt.Errorf("anthropic init: %w (set ANTHROPIC_API_KEY)", err)
		}
		strat = &agent.Strategist{
			Client:         c,
			AvailableTools: []string{"synthetic_recon", "tcp_portscan", "httpx"},
			MaxSteps:       6,
		}
		llmDescription = fmt.Sprintf("anthropic://%s (LIVE; expect ~$0.01-0.10 cost)", c.Model)
	case "vllm":
		c, err := llm.VLLMClientFromEnv()
		if err != nil {
			return fmt.Errorf("vllm init: %w (set AUSPEX_LLM_ENDPOINT, e.g. http://100.109.172.64:8080)", err)
		}
		strat = &agent.Strategist{
			Client:         c,
			AvailableTools: []string{"synthetic_recon", "tcp_portscan", "httpx"},
			MaxSteps:       6,
		}
		llmDescription = fmt.Sprintf("vllm://%s served by %s (LIVE; rigrun-Gemma-4 path)", c.Model, c.BaseURL)
	default:
		return fmt.Errorf("unknown AUSPEX_DEMO_LLM=%q (use: stub | anthropic | vllm)", mode)
	}
	logf("strategist: %s", llmDescription)

	// --- 6. Run the agent loop ---

	events := make(chan agent.RunEvent, 256)
	r := &agent.Runner{
		Strategist:              strat,
		Gate:                    g,
		Wrappers:                wreg,
		AuditRegistry:           auditReg,
		Events:                  events,
		EngagementID:            compiled.EngagementID,
		Caller:                  "user-demo-praetor",
		Classification:          "UNCLASS",
		CallerClearance:         "UNCLASS",
		MaxReplans:              3,
		MaxFindingDrivenReplans: 2,
	}

	logf("starting agent loop...")
	timeout := 90 * time.Second
	if mode != "stub" {
		timeout = 180 * time.Second // real LLM latency budget
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	outcome, err := r.Run(ctx, "Recon the synthetic vulnerable lab on 127.0.0.1 (ports 8080 + 8081). Identify open services and HTTP technology. Authorized tools: tcp_portscan, synthetic_recon, httpx.")
	if err != nil {
		return fmt.Errorf("Runner.Run: %w", err)
	}
	close(events)
	logf("loop complete: executed=%d refused=%d escalated=%v",
		len(outcome.Executed), len(outcome.Refused), outcome.EscalatedToOperator)

	if len(outcome.Executed) == 0 {
		return errors.New("ASSERT FAIL: no steps executed")
	}

	// --- 7. Read + verify the audit chain ---

	chainPath, err := auditReg.ChainPath(compiled.EngagementID)
	if err != nil {
		return fmt.Errorf("ChainPath: %w", err)
	}
	entries, err := readJSONLEntries(chainPath)
	if err != nil {
		return fmt.Errorf("read chain: %w", err)
	}
	logf("audit chain: %d entries", len(entries))

	verifyRes, err := auditReg.Verify(compiled.EngagementID)
	if err != nil {
		return fmt.Errorf("audit.Verify: %w", err)
	}
	if !verifyRes.Valid {
		return fmt.Errorf("ASSERT FAIL: audit chain invalid: %+v", verifyRes.FirstFailure)
	}
	logf("audit chain HMAC-verified")

	// --- 8. Build + verify replay manifest ---

	policyHash := hashOfFile(signedPath)
	manifest, err := replay.Build(replay.BuildOptions{
		EngagementID: compiled.EngagementID,
		PolicyHash:   policyHash,
		Entries:      entries,
	})
	if err != nil {
		return fmt.Errorf("replay.Build: %w", err)
	}
	manifestPath := filepath.Join(outRoot, "replay-manifest.json")
	manData, _ := json.MarshalIndent(manifest, "", "  ")
	_ = os.WriteFile(manifestPath, manData, 0o644) //nolint:gosec
	logf("replay manifest: %d invocations, %d findings",
		len(manifest.ToolInvocations), len(manifest.Findings))

	mres := replay.Verify(manifest, entries)
	if !mres.Valid {
		return fmt.Errorf("ASSERT FAIL: replay manifest does not verify: %s", mres.Mismatch)
	}
	logf("replay manifest VERIFIED")

	// --- 9. Build the Markdown report ---

	rep := buildReport(compiled, outcome, entries, verifyRes, chainPath, policyHash, mode)
	repBytes, err := report.RenderMarkdown(&rep)
	if err != nil {
		return fmt.Errorf("RenderMarkdown: %w", err)
	}
	reportPath := filepath.Join(outRoot, "report.md")
	if err := os.WriteFile(reportPath, repBytes, 0o644); err != nil { //nolint:gosec
		return fmt.Errorf("write report: %w", err)
	}
	logf("report: %s (%d bytes, %d findings)", reportPath, len(repBytes), len(rep.Findings))

	// --- 10. Summary ---

	allFindings := []wrapper.Finding{}
	for _, es := range outcome.Executed {
		allFindings = append(allFindings, es.Findings...)
	}

	summary := map[string]any{
		"engagement_id":        compiled.EngagementID,
		"output_dir":           outRoot,
		"llm_mode":             mode,
		"llm_description":      llmDescription,
		"policy_signed":        signedPath,
		"audit_chain":          chainPath,
		"audit_chain_valid":    verifyRes.Valid,
		"audit_entries":        verifyRes.EntryCount,
		"manifest":             manifestPath,
		"manifest_verified":    mres.Valid,
		"manifest_invocations": len(manifest.ToolInvocations),
		"manifest_findings":    len(manifest.Findings),
		"report":               reportPath,
		"report_bytes":         len(repBytes),
		"executed_steps":       len(outcome.Executed),
		"refused_steps":        len(outcome.Refused),
		"escalated":            outcome.EscalatedToOperator,
		"total_findings":       len(allFindings),
		"v04_assertions": map[string]bool{
			"policy_signed_and_verified": true,
			"gate_loaded_with_checks":    g.CheckCount() >= 6,
			"steps_executed":             len(outcome.Executed) > 0,
			"audit_chain_hmac_valid":     verifyRes.Valid,
			"replay_manifest_built":      true,
			"replay_manifest_verifies":   mres.Valid,
			"manifest_has_invocations":   len(manifest.ToolInvocations) > 0,
			"report_rendered":            len(repBytes) > 0,
			"real_llm_drove_plan":        mode != "stub",
		},
	}
	summaryPath := filepath.Join(outRoot, "summary.json")
	summaryBytes, _ := json.MarshalIndent(summary, "", "  ")
	if err := os.WriteFile(summaryPath, summaryBytes, 0o644); err != nil { //nolint:gosec
		return fmt.Errorf("write summary: %w", err)
	}

	logf("--- v0.4 assertions ---")
	allPass := true
	for k, v := range summary["v04_assertions"].(map[string]bool) {
		mark := "PASS"
		if !v {
			mark = "FAIL"
			if k == "real_llm_drove_plan" {
				mark = "SKIP (stub mode)"
				continue
			}
			allPass = false
		}
		fmt.Printf("  [%s] %s\n", mark, k)
	}
	if !allPass {
		return errors.New("v0.4 release-gate assertions FAILED")
	}
	logf("summary: %s", summaryPath)
	return nil
}

// buildReport constructs a report.Report from outcome + audit
// entries. Same shape as v0.3 demo but tags the report's
// GeneratedBy with the LLM mode so the artifact is self-
// describing about which LLM produced the plans.
func buildReport(
	compiled *policy.SignetPolicy,
	outcome *agent.Outcome,
	entries []audit.Entry,
	verifyRes audit.VerifyResult,
	chainPath, policyHash, llmMode string,
) report.Report {
	rep := report.Report{
		SchemaVersion: report.SchemaVersion,
		GeneratedAt:   time.Now().UTC(),
		GeneratedBy:   "demo-v0.4-praetor[" + llmMode + "]",
		Engagement: report.EngagementSummary{
			ID:             compiled.EngagementID,
			State:          "active",
			PolicyHash:     policyHash,
			PolicySignedBy: compiled.SignedBy,
			PolicyVersion:  1,
			CreatedAt:      time.Now().UTC(),
			StateChangedAt: time.Now().UTC(),
		},
		AuditChain: report.AuditChainSummary{
			Path:          chainPath,
			EntryCount:    verifyRes.EntryCount,
			EarliestEntry: verifyRes.EarliestEntry,
			LatestEntry:   verifyRes.LatestEntry,
			Verified:      verifyRes.Valid,
		},
		GateActivity: report.GateActivitySummary{
			RefusalsByCheck:    map[string]int{},
			EscalationsByCheck: map[string]int{},
		},
	}
	for _, e := range entries {
		switch e.Kind {
		case audit.KindCheckResult:
			rep.GateActivity.TotalDecisions++
			switch e.Outcome {
			case audit.OutcomeAllow:
				rep.GateActivity.AllowCount++
			case audit.OutcomeRefuse:
				rep.GateActivity.RefuseCount++
				rep.GateActivity.RefusalsByCheck[e.Check]++
			case audit.OutcomeEscalate:
				rep.GateActivity.EscalateCount++
				rep.GateActivity.EscalationsByCheck[e.Check]++
			}
		case audit.KindToolInvocation:
			tool, _ := e.Detail["tool"].(string)
			target, _ := e.Detail["target"].(string)
			invID, _ := e.Detail["invocation_id"].(string)
			bundleHash, _ := e.Detail["bundle_hash"].(string)
			findingCount := 0
			if v, ok := e.Detail["finding_count"]; ok {
				switch n := v.(type) {
				case float64:
					findingCount = int(n)
				case int:
					findingCount = n
				}
			}
			rep.Invocations = append(rep.Invocations, report.InvocationSummary{
				InvocationID: invID,
				Tool:         tool,
				Target:       target,
				FindingCount: findingCount,
				BundleHash:   bundleHash,
				StartedAt:    e.Timestamp,
				CompletedAt:  e.Timestamp,
			})
		}
	}
	for _, es := range outcome.Executed {
		for _, f := range es.Findings {
			cls := string(f.EvidenceClass)
			if cls == "" {
				cls = string(wrapper.EvidenceObserved)
			}
			rep.Findings = append(rep.Findings, report.FindingSummary{
				Kind:          f.Kind,
				Asset:         f.Asset,
				Severity:      f.Severity,
				Title:         f.Title,
				Description:   f.Description,
				SourceTool:    es.Step.Tool,
				InvocationID:  es.InvocationID,
				Detail:        f.Detail,
				EvidenceClass: cls,
			})
		}
	}
	return rep
}

func fixedKeypair() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

// demoStrategistStub is the deterministic fallback Strategist
// used when AUSPEX_DEMO_LLM=stub. Same behavior as the v0.3 demo
// so v0.4 in stub mode reproduces the v0.3 release-gate proof.
type demoStrategistStub struct {
	plans []agent.Plan
	idx   int
}

func (demoStrategistStub) Name() string { return "demo-strategist-stub" }

func (s *demoStrategistStub) Propose(_ context.Context, in agent.ProposeInput) (*agent.Plan, error) {
	if s.idx >= len(s.plans) {
		return &agent.Plan{PlanID: "exhausted", EngagementID: in.EngagementID}, nil
	}
	p := s.plans[s.idx]
	s.idx++
	return &p, nil
}

func (s *demoStrategistStub) Critique(ctx context.Context, in agent.CritiqueInput) (*agent.Plan, error) {
	return s.Propose(ctx, agent.ProposeInput{
		EngagementID: in.EngagementID,
		Goal:         in.Goal,
	})
}

func demoCannedPlans(engID string) []agent.Plan {
	return []agent.Plan{
		{
			PlanID:       "demo-plan-1-recon",
			EngagementID: engID,
			Steps: []agent.Step{
				{StepID: "s1-portscan-localhost", Tool: "tcp_portscan", Target: "127.0.0.1", Action: "scan",
					Rationale: "Initial port discovery on the lab loopback.",
					Params:    map[string]any{"ports": "8080,8081,8443"}},
				{StepID: "s2-synthetic-recon", Tool: "synthetic_recon", Target: "lab.local", Action: "scan",
					Rationale: "Synthetic OSINT placeholder (no external dependency)."},
			},
		},
		{
			PlanID:       "demo-plan-2-httpprobe",
			EngagementID: engID,
			Steps: []agent.Step{
				{StepID: "s3-httpx-nginx", Tool: "httpx", Target: "http://127.0.0.1:8080", Action: "scan",
					Rationale: "HTTP fingerprint the open port found in plan 1."},
				{StepID: "s4-httpx-juiceshop", Tool: "httpx", Target: "http://127.0.0.1:8081", Action: "scan",
					Rationale: "HTTP fingerprint the second open port."},
			},
		},
	}
}

func readJSONLEntries(path string) ([]audit.Entry, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	var entries []audit.Entry
	for _, line := range splitLines(data) {
		if len(line) == 0 {
			continue
		}
		var e audit.Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("parse entry: %w", err)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func splitLines(data []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' {
			out = append(out, data[start:i])
			start = i + 1
		}
	}
	if start < len(data) {
		out = append(out, data[start:])
	}
	return out
}

func hashOfFile(path string) string {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return "unknown"
	}
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
