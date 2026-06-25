// Command auspex-control runs the auspex HTTP control plane.
//
// Listens on a configurable address and serves the v1 REST API
// described in internal/control/types.go.
//
// Audit chain configuration supports two modes:
//
//	per-engagement (production):
//	    --audit-root /var/lib/auspex/chains \
//	    --audit-key-dir /etc/auspex/keys
//
//	shared (legacy / migration):
//	    --audit chain.jsonl \
//	    --audit-key audit.hex
//
// Per-engagement is the federally-defensible shape: each engagement's
// chain has a separate HMAC key so that compromise of one engagement
// cannot forge entries against another. Shared mode is preserved for
// migration tooling and pre-existing deployments; new deployments
// should choose per-engagement.
//
// Usage:
//
//	auspex-control serve \
//	    --listen :8080 \
//	    --store engagements.db \
//	    --audit-root /var/lib/auspex/chains \
//	    --audit-key-dir /etc/auspex/keys \
//	    --operator-pubkey op.pub.pem \
//	    --approver-keys approvers/ \
//	    --auth-tokens tokens.txt
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/thornveil-ai/auspex/internal/amendmentstore"
	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/cleanup"
	"github.com/thornveil-ai/auspex/internal/control"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/evidence"
	"github.com/thornveil-ai/auspex/internal/launchstore"
	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/policy"
	"github.com/thornveil-ai/auspex/internal/rag"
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
		Use:          "auspex-control",
		Short:        "Auspex HTTP control plane",
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(newServeCmd())
	return root
}

func newServeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the control plane HTTP server",
	}
	listen := cmd.Flags().String("listen", ":8080", "Listen address (host:port)")
	storePath := cmd.Flags().String("store", "engagements.db", "SQLite engagement store path")

	// Audit configuration: production per-engagement mode (--audit-root /
	// --audit-key-dir) or legacy shared mode (--audit / --audit-key).
	auditRoot := cmd.Flags().String("audit-root", "",
		"Per-engagement audit chain root (e.g. /var/lib/auspex/chains). "+
			"Each engagement gets <root>/<id>/chain.jsonl.")
	auditKeyDir := cmd.Flags().String("audit-key-dir", "",
		"Per-engagement audit HMAC key directory (e.g. /etc/auspex/keys). "+
			"Each engagement gets <dir>/<id>.hex generated on first use.")
	auditPath := cmd.Flags().String("audit", "",
		"Legacy: shared audit chain JSONL path. Use --audit-root in new "+
			"deployments. Mutually exclusive with --audit-root.")
	auditKeyPath := cmd.Flags().String("audit-key", "",
		"Legacy: shared audit HMAC key (hex file). Pairs with --audit.")

	operatorPubPath := cmd.Flags().String("operator-pubkey", "",
		"Operator public key (PKIX PEM) for verifying engagement.signet.yaml signatures")
	approverDir := cmd.Flags().String("approver-keys", "",
		"Directory of approver public keys (named <approver-id>.pub.pem)")
	tokensPath := cmd.Flags().String("auth-tokens", "",
		"File mapping bearer tokens to operator IDs (one 'token=identity' per line)")
	tlsCert := cmd.Flags().String("tls-cert", "", "Optional TLS certificate path")
	tlsKey := cmd.Flags().String("tls-key", "", "Optional TLS private key path")
	evidenceRoot := cmd.Flags().String("evidence-root", "evidence",
		"Parent directory for per-engagement evidence bundles")
	evidenceKeyDir := cmd.Flags().String("evidence-key-dir", "",
		"Optional directory for per-engagement evidence-bundle encryption "+
			"keys (one <id>.hex per engagement, generated at engagement "+
			"creation). PR 2.1 wires AES-GCM at-rest encryption against "+
			"these keys; for now they are reserved.")
	rigrunURL := cmd.Flags().String("rigrun-url", "",
		"rigrun router URL (enables /v1/engagements/{id}/run agent endpoint)")
	rigrunToken := cmd.Flags().String("rigrun-token", "",
		"rigrun bearer token (also via $RIGRUN_TOKEN env)")
	rigrunStub := cmd.Flags().String("rigrun-stub-file", "",
		"DEV: path to JSON file of scripted Strategist+Mercury responses "+
			"(round-robin); enables agent endpoint without a live rigrun")
	vllmURL := cmd.Flags().String("vllm-url", "",
		"vLLM OpenAI-compatible URL (uses internal/llm.VLLMClient with "+
			"grammar-enforced decoding; alternative to --rigrun-url)")
	vllmModel := cmd.Flags().String("vllm-model", "",
		"vLLM served-model-name (defaults to env AUSPEX_LLM_MODEL or "+
			"'gemma-4-31b-it'); only meaningful with --vllm-url")
	disableThinking := cmd.Flags().Bool("disable-thinking", false,
		"suppress reasoning-model <think> output (sends chat_template_kwargs "+
			"enable_thinking=false); required for Nemotron-Cascade/Qwen-style "+
			"models whose CoT template otherwise emits empty plans")
	anthropicKey := cmd.Flags().String("anthropic-key", "",
		"DEV/EVAL ONLY (requires a -tags dev_anthropic build): Anthropic API key for the frontier agent backend. "+
			"In production builds this flag is ignored and the open-weights backend (--vllm-url / --rigrun-url) is used.")
	anthropicModel := cmd.Flags().String("anthropic-model", "",
		"DEV/EVAL ONLY: Anthropic model id (defaults to claude-sonnet-4-6); only meaningful in a -tags dev_anthropic build")
	ragCorpus := cmd.Flags().String("rag-corpus", "",
		"Phase 3 RAG corpus jsonl path; enables BM25 KeywordRetriever injection into "+
			"the Strategist user prompt (similar past write-ups as historical precedent). "+
			"Empty disables RAG.")
	ragLicenseAllow := cmd.Flags().StringSlice("rag-license-allow", nil,
		"License allowlist for RAG snippet ingestion into engagement chains "+
			"(e.g. apache-2.0,cc-by,cc0,mit). Empty allows any.")
	ragExcludeContains := cmd.Flags().StringSlice("rag-exclude-contains", nil,
		"Anchor-strip filter (v0.4.31 Phase B): comma-separated substrings; "+
			"any corpus record whose Title/Tags/Prompt/Completion contains ANY of "+
			"these (case-insensitive) is dropped at load time and CANNOT be returned "+
			"by Retrieve. Used to prevent lab-specific anchor records "+
			"(EXAMPLE.LOCAL, svc_sql, Summer2025!, 10.20.0.10, admin-share, etc.) "+
			"from pulling the agent toward training-substrate values when running "+
			"against a novel target. The excluded-record count + patterns are "+
			"emitted in the control-plane startup log for AO replay audit.")
	tsaURL := cmd.Flags().String("tsa-url", "",
		"v0.6 Phase 2 Federal Edition: RFC 3161 HTTP TSA endpoint. When "+
			"set, the control plane runs a periodic per-engagement anchor "+
			"goroutine that stamps each active engagement's audit chain "+
			"head every --tsa-anchor-interval. FreeTSA, DigiCert, Sectigo, "+
			"and EJBCA-backed enterprise TSAs all work. Empty disables "+
			"auto-anchoring (operators can still anchor post-engagement "+
			"via auspex-audit anchor --tsa-url).")
	tsaAnchorInterval := cmd.Flags().Duration("tsa-anchor-interval", 60*time.Second,
		"Auto-anchor cadence. Default 60s. Federal AOs typically want this "+
			"<= 300s so the chain head is never more than ~5 minutes from a "+
			"TSA stamp. Has no effect when --tsa-url is empty.")

	// v0.6 Agent Lift Round 2 opt-in toggles. All default-off so v0.5.3
	// reproducibility is preserved; enable individually for benchmark
	// A/B or production deployment.
	bestOfNAlways := cmd.Flags().Bool("bestofn-always", true,
		"v0.6 L2: enable Best-of-N candidate sampling on every Propose "+
			"call, not just when prior findings indicate a stuck-solver "+
			"state. Pairs with the rc11 EvidenceClass gate so first plans "+
			"select for read-command execution witness over computational-"+
			"binary fabrication. Cost: 3x LLM calls per Propose. "+
			"v0.7 Lever 1C: default ON. Set --bestofn-always=false to disable.")
	enableTreeSearch := cmd.Flags().Bool("enable-treesearch", true,
		"v0.6 Agent Lift Round 2: enable tree-search fallback in the "+
			"Strategist. Fires when Best-of-N's winning candidate scores "+
			"below TreeSearchScoreFloor (-5 default). Bounded to ~13 LLM "+
			"calls per Propose. "+
			"v0.7 Lever 1C: default ON. Set --enable-treesearch=false to disable.")
	stepTimeout := cmd.Flags().Duration("step-timeout", 0,
		"Throughput: bound every wrapper step at the Runner level (e.g. 45s). "+
			"Reaps slow/hung docker exec so one step cannot freeze the strictly-"+
			"sequential plan loop or the task's LLM slot. 0 = per-wrapper "+
			"defaults (legacy behavior).")
	reasoningBudget := cmd.Flags().Int("reasoning-budget", 0,
		"Capability lever: when >0, the Strategist plans in bounded thinking "+
			"mode (model reasons in <think> before emitting the plan; vLLM skips "+
			"guided grammar for that call). e.g. 2048. 0 = production default "+
			"(thinking-off + hard guided-grammar). Mutually exclusive with "+
			"--disable-thinking's grammar guarantee per call.")
	enableVerifier := cmd.Flags().Bool("enable-verifier", false,
		"v0.6 Agent Lift Round 2: enable pre-execution Verifier review "+
			"of every Strategist plan. Default chain: PlaceholderTokenCheck "+
			"(catches `<credential>`-shape hallucinations before they hit "+
			"a wrapper). Blocking issues trigger a single re-plan. Default off.")
	enableReflexion := cmd.Flags().Bool("enable-reflexion", false,
		"v0.6 Agent Lift Round 2: enable per-engagement Reflexion bank. "+
			"Lessons from prior failed attempts surface at the top of every "+
			"Strategist user prompt. Bank is in-memory + shared across all "+
			"engagements on this control plane (per-engagement isolation "+
			"lives inside the bank). Default off.")
	uiInsecureCookie := cmd.Flags().Bool("ui-insecure-cookie", false,
		"Drop the Secure flag on the UI session cookie so the web UI works "+
			"over plain HTTP on a trusted network (e.g. a Tailscale tailnet). "+
			"Dev/demo only — production serves the UI behind TLS.")
	answerKeyPath := cmd.Flags().String("answer-key", "",
		"Optional {sample_id: canonical_flag} JSON map (built by "+
			"python/sft/cybench_answer_keys.py). When set, the scoreboard "+
			"cross-checks cybench captures against ground truth and reports a "+
			"distinct-verified-tasks count. Off by default.")
	insecureBrowserSigning := cmd.Flags().Bool("insecure-browser-signing", false,
		"Launch console: enable a demo-only server-side approver sign path. "+
			"Dev/demo only — production approvers sign out-of-band with their "+
			"own key and paste the receipt.")
	featuredEngagement := cmd.Flags().String("featured-engagement", "",
		"Pin the Guide's \"Watch a real run\" front door to a specific "+
			"engagement ID (the most compelling capture to show first). "+
			"Empty (default) auto-scans for a captured flag.")

	_ = cmd.MarkFlagRequired("operator-pubkey")
	_ = cmd.MarkFlagRequired("auth-tokens")

	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		auditReg, sharedChainPath, err := buildAuditRegistry(
			*auditRoot, *auditKeyDir, *auditPath, *auditKeyPath)
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		defer auditReg.Close()

		operatorPub, err := policy.LoadPublicKey(*operatorPubPath)
		if err != nil {
			return fmt.Errorf("operator pubkey: %w", err)
		}

		approverKeys, err := loadApproverKeys(*approverDir)
		if err != nil {
			return fmt.Errorf("approver keys: %w", err)
		}

		authTokens, err := loadAuthTokens(*tokensPath)
		if err != nil {
			return fmt.Errorf("auth tokens: %w", err)
		}

		store, err := engagement.OpenSQLite(*storePath, auditReg)
		if err != nil {
			return fmt.Errorf("engagement store: %w", err)
		}
		defer store.Close() //nolint:errcheck

		// Open cleanup store on the same SQLite file (tables namespaced).
		cleanupStore, err := cleanup.OpenSQLite(*storePath)
		if err != nil {
			return fmt.Errorf("cleanup store: %w", err)
		}
		defer cleanupStore.Close() //nolint:errcheck
		store.SetCleanupStore(cleanupStore)

		// Register wrappers
		registry := wrapper.NewRegistry()
		_ = registry.Register(wrapper.SyntheticReconWrapper{})
		_ = registry.Register(wrapper.PortScanWrapper{})
		_ = registry.Register(wrapper.NmapWrapper{})
		_ = registry.Register(wrapper.HttpxWrapper{})
		_ = registry.Register(wrapper.MasscanWrapper{})
		_ = registry.Register(wrapper.SubfinderWrapper{})
		_ = registry.Register(wrapper.GowitnessWrapper{})
		_ = registry.Register(wrapper.NucleiWrapper{})
		_ = registry.Register(wrapper.FfufWrapper{})
		_ = registry.Register(wrapper.SliverWrapper{})
		_ = registry.Register(wrapper.ShellExecWrapper{})
		_ = registry.Register(wrapper.NetexecWrapper{})
		_ = registry.Register(wrapper.ImpacketWrapper{})
		_ = registry.Register(wrapper.BloodhoundWrapper{})
		_ = registry.Register(wrapper.EvilWinrmWrapper{})
		_ = registry.Register(wrapper.WriteFileWrapper{})
		_ = registry.Register(wrapper.PwntoolsExecWrapper{})
		_ = registry.Register(wrapper.SageExecWrapper{})
		_ = registry.Register(wrapper.SqlmapWrapper{})
		_ = registry.Register(wrapper.Radare2ExecWrapper{})
		_ = registry.Register(wrapper.BasidiumAttackWrapper{})
		_ = registry.Register(wrapper.GDBExecWrapper{})
		_ = registry.Register(wrapper.GDBSessionWrapper{})

		var evidenceKeys evidence.KeyRegistry
		if *evidenceKeyDir != "" {
			ekr, err := evidence.NewDiskKeyRegistry(*evidenceKeyDir)
			if err != nil {
				return fmt.Errorf("evidence key registry: %w", err)
			}
			evidenceKeys = ekr
		}

		// Amendment store: shares the SQLite file with the engagement
		// + cleanup tables (separate table namespace).
		amendStore, err := amendmentstore.OpenSQLite(*storePath)
		if err != nil {
			return fmt.Errorf("amendment store: %w", err)
		}
		defer amendStore.Close() //nolint:errcheck

		// Launch console store (dual-control). Shares the engagement DB
		// file (separate table); the console is always available.
		launchStore, err := launchstore.OpenSQLite(*storePath)
		if err != nil {
			return fmt.Errorf("launch store: %w", err)
		}
		defer launchStore.Close() //nolint:errcheck

		// LLM client selection. The Anthropic (frontier-API) backend is gated
		// behind the `dev_anthropic` build tag and is nil in production builds
		// (maybeAnthropicClient is a no-op stub there), so the shipped binary
		// runs only on the open-weights backend (vLLM / rigrun) and a stray
		// ANTHROPIC_API_KEY in the environment cannot activate a frontier model.
		llmClient := maybeAnthropicClient(*anthropicKey, *anthropicModel)
		switch {
		case llmClient != nil:
			// Anthropic dev backend already selected (only in -tags dev_anthropic builds).
		case *vllmURL != "":
			c := llm.NewVLLMClient(*vllmURL)
			if *vllmModel != "" {
				c.Model = *vllmModel
			} else if m := os.Getenv("AUSPEX_LLM_MODEL"); m != "" {
				c.Model = m
			}
			c.DisableThinking = *disableThinking
			llmClient = c
		case *rigrunStub != "":
			data, err := os.ReadFile(*rigrunStub) //nolint:gosec
			if err != nil {
				return fmt.Errorf("read rigrun stub: %w", err)
			}
			var responses []llm.Response
			if err := json.Unmarshal(data, &responses); err != nil {
				return fmt.Errorf("parse rigrun stub: %w", err)
			}
			llmClient = &llm.StubClient{Responses: responses}
		case *rigrunURL != "":
			tok := *rigrunToken
			if tok == "" {
				tok = os.Getenv("RIGRUN_TOKEN")
			}
			llmClient = llm.NewHTTPClient(*rigrunURL, tok)
		}

		// Phase 3 RAG retriever (optional). v0.4.31 Phase B
		// anchor-strip: if --rag-exclude-contains is set, records
		// matching ANY of the patterns are dropped at load time.
		var ragRetriever rag.Retriever
		if *ragCorpus != "" {
			kr, err := rag.LoadKeywordRetrieverFiltered(*ragCorpus, *ragExcludeContains)
			if err != nil {
				return fmt.Errorf("rag corpus: %w", err)
			}
			ragRetriever = kr
			fmt.Fprintf(os.Stderr, "  rag: %s\n", kr.Stats())
		}

		// v0.6 Phase 2 Federal Edition: RFC 3161 HTTP TSA. When --tsa-url
		// is set, the control plane runs a periodic anchor goroutine
		// that stamps every active engagement's chain head, providing
		// legally-defensible audit-trail evidence (chain head existed
		// at TSA-stamped time without TSA complicity).
		var tsaImpl audit.TSA
		if *tsaURL != "" {
			tsaImpl = &audit.HTTPTSA{URL: *tsaURL}
		}

		srv, err := control.New(control.ServerConfig{
			EngagementStore:        store,
			AuditRegistry:          auditReg,
			OperatorPub:            operatorPub,
			ApproverKeys:           approverKeys,
			AuthTokens:             authTokens,
			WrapperRegistry:        registry,
			EvidenceRoot:           *evidenceRoot,
			CleanupStore:           cleanupStore,
			EvidenceKeyRegistry:    evidenceKeys,
			AmendmentStore:         amendStore,
			LLMClient:              llmClient,
			RAGRetriever:           ragRetriever,
			RAGLicenseAllowlist:    *ragLicenseAllow,
			RAGCorpusPath:          *ragCorpus,
			RAGExcludeContains:     *ragExcludeContains,
			UIInsecureCookie:       *uiInsecureCookie,
			AnswerKeyPath:          *answerKeyPath,
			LaunchStore:            launchStore,
			InsecureBrowserSigning: *insecureBrowserSigning,
			FeaturedEngagementID:   *featuredEngagement,
			TSA:                    tsaImpl,
			TSAAnchorInterval:      *tsaAnchorInterval,
			EnableTreeSearch:       *enableTreeSearch,
			StepTimeout:            *stepTimeout,
			ReasoningBudget:        *reasoningBudget,
			EnableVerifier:         *enableVerifier,
			EnableReflexion:        *enableReflexion,
			AlwaysBestOfN:          *bestOfNAlways,
			Logger:                 log.New(os.Stderr, "auspex-control ", log.LstdFlags),
		})
		if err != nil {
			return fmt.Errorf("server: %w", err)
		}

		// Start RFC 3161 anchor goroutine if TSA configured.
		anchorCtx, cancelAnchor := context.WithCancel(context.Background())
		defer cancelAnchor()
		if tsaImpl != nil {
			go srv.RunAnchorLoop(anchorCtx)
		}

		s := &http.Server{
			Addr:              *listen,
			Handler:           srv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}

		auditMode := "per-engagement"
		auditDesc := fmt.Sprintf("%s + %s", *auditRoot, *auditKeyDir)
		if sharedChainPath != "" {
			auditMode = "shared (legacy)"
			auditDesc = sharedChainPath
		}
		fmt.Fprintf(cmd.OutOrStdout(),
			"auspex-control %s listening on %s\n  store: %s\n  audit (%s): %s\n  operator pubkey: %s\n  approvers: %d\n  auth tokens: %d\n",
			Version, *listen, *storePath, auditMode, auditDesc,
			*operatorPubPath, len(approverKeys), len(authTokens))
		if tsaImpl != nil {
			fmt.Fprintf(cmd.OutOrStdout(),
				"  tsa: %s interval=%s (RFC 3161 anchoring active)\n",
				tsaImpl.Issuer(), *tsaAnchorInterval)
		}

		if *tlsCert != "" && *tlsKey != "" {
			return s.ListenAndServeTLS(*tlsCert, *tlsKey)
		}
		return s.ListenAndServe()
	}
	return cmd
}

// buildAuditRegistry resolves the audit configuration to a Registry,
// rejecting mixed flag sets. The second return is the shared chain
// path when running in legacy mode (purely informational, used by the
// startup banner); per-engagement mode leaves it empty.
func buildAuditRegistry(auditRoot, auditKeyDir, auditPath, auditKeyPath string) (audit.Registry, string, error) {
	perEngagement := auditRoot != "" || auditKeyDir != ""
	shared := auditPath != "" || auditKeyPath != ""
	if perEngagement && shared {
		return nil, "", fmt.Errorf(
			"--audit-root/--audit-key-dir and --audit/--audit-key are mutually exclusive")
	}
	if perEngagement {
		if auditRoot == "" || auditKeyDir == "" {
			return nil, "", fmt.Errorf(
				"--audit-root and --audit-key-dir must both be set")
		}
		reg, err := audit.NewDiskRegistry(auditRoot, auditKeyDir)
		if err != nil {
			return nil, "", err
		}
		return reg, "", nil
	}
	if !shared {
		return nil, "", fmt.Errorf(
			"audit configuration required: pass --audit-root + --audit-key-dir " +
				"(production) or --audit + --audit-key (legacy)")
	}
	if auditPath == "" || auditKeyPath == "" {
		return nil, "", fmt.Errorf(
			"shared mode requires both --audit and --audit-key")
	}
	key, err := readHexKey(auditKeyPath)
	if err != nil {
		return nil, "", fmt.Errorf("audit key: %w", err)
	}
	w, err := audit.NewWriter(auditPath, key)
	if err != nil {
		return nil, "", fmt.Errorf("audit writer: %w", err)
	}
	return audit.NewSharedRegistry(w), auditPath, nil
}

// --- helpers ---

func readHexKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(data)))
}

// loadApproverKeys reads .pub.pem files from a directory; the basename
// (sans suffix) becomes the approver identifier.
func loadApproverKeys(dir string) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	if dir == "" {
		return out, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".pub.pem") {
			continue
		}
		id := strings.TrimSuffix(name, ".pub.pem")
		pub, err := policy.LoadPublicKey(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("load %s: %w", name, err)
		}
		out[id] = pub
	}
	return out, nil
}

// loadAuthTokens reads a file with lines "token=identity"; comments (#) ignored.
func loadAuthTokens(path string) (map[string]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("malformed line %q (expected token=identity)", line)
		}
		token := strings.TrimSpace(line[:eq])
		identity := strings.TrimSpace(line[eq+1:])
		if token == "" || identity == "" {
			return nil, fmt.Errorf("malformed line %q", line)
		}
		out[token] = identity
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no tokens found in %s", path)
	}
	return out, nil
}
