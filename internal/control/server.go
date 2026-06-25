package control

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/thornveil-ai/auspex/internal/agent"
	"github.com/thornveil-ai/auspex/internal/amendmentstore"
	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/cleanup"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/evidence"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/launchstore"
	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/rag"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// Version is set at link time.
const Version = "v0.1.0-dev"

// Server is the auspex HTTP control plane.
//
// Holds shared state (engagement store, audit registry, operator/approver
// pubkeys, auth tokens) and lazily caches gates per engagement.
type Server struct {
	cfg ServerConfig

	store         *engagement.SQLiteStore
	auditRegistry audit.Registry

	// gates caches one Gate per engagement (lazy-loaded on first evaluate).
	gateMu sync.RWMutex
	gates  map[string]*gate.Gate

	// approverKeys is the static map provided at startup; production may
	// hot-reload from IdP.
	approverKeys map[string]ed25519.PublicKey

	// operatorPub is the public key used to verify engagement.signet.yaml
	// signatures when loading a gate. v0.1 supports a single operator key;
	// v0.2 will support per-engagement operator keys via a directory.
	operatorPub ed25519.PublicKey

	// authTokens maps bearer-token to operator identity.
	authTokens map[string]string

	// sessions is the server-side session-ID -> bearer-token mapping
	// for UI auth. HIGH-2 mitigation (Vexera pentest 2026-05-23):
	// the cookie now carries an opaque random ID, not the bearer.
	// Stealing the cookie still defeats UI auth (until operator
	// rotates) but the bearer token never appears in the cookie or
	// in any HTTP response body.
	sessions *sessionStore

	// wrapperRegistry holds tool wrappers available for invocation.
	// Optional: if nil, /invoke returns 503.
	wrapperRegistry *wrapper.Registry

	// evidenceRoot is the parent directory under which per-engagement /
	// per-invocation evidence bundles are written.
	evidenceRoot string

	// cleanupStore auto-registers ProducedArtifacts after invoke.
	cleanupStore cleanup.Store

	// evidenceKeys generates and resolves per-engagement evidence-bundle
	// encryption keys. Optional in v0.x — when nil, engagements are
	// created with EvidenceKeyRef="" and PR 2.1's encryption layer is
	// disabled. Required for federal deployments.
	evidenceKeys evidence.KeyRegistry

	// amendments persists proposed/signed/applied amendments per
	// engagement. Optional; when nil, the amendment UI returns 503.
	amendments amendmentstore.Store

	// llmClient powers the agent /run endpoint. Optional; when
	// nil, /run returns 503 so the operator knows the agent layer
	// isn't wired into this control plane instance.
	llmClient llm.Client

	// ragRetriever, when set, makes the Strategist consult a
	// keyword/embedding-based corpus at plan time. Optional --
	// nil disables Phase 3 RAG and the Strategist runs unchanged.
	//
	// Guarded by ragMu so POST /v1/rag/reload can hot-swap the
	// retriever (re-reading the corpus file from disk) without a
	// process restart — closes the corpus-cache gap where records
	// appended after boot were never indexed by the running process.
	ragMu         sync.RWMutex
	ragRetriever  rag.Retriever
	ragCorpusPath string   // set when RAG was loaded from a file; enables reload
	ragExclude    []string // exclude-contains patterns, replayed on reload

	// uiInsecureCookie drops the Secure flag on the UI session cookie
	// (dev/demo over plain HTTP on a trusted tailnet). See ServerConfig.
	uiInsecureCookie bool

	// answerKeys is the optional {sample_id: canonical_flag} map for the
	// scoreboard's cybench cross-check. nil (default) = cross-check off,
	// the scoreboard behaves exactly as before. See ServerConfig.
	answerKeys answerKeyMap

	// featuredEng caches the engagement the Guide's "Watch a real run"
	// button points at — picked once (a run that actually CAPTURED a flag,
	// so a first-time viewer sees a win, not a no-capture run). Computed
	// lazily on first Guide load; guarded by featuredOnce.
	featuredOnce sync.Once
	featuredEng  string
	// featuredPin, when set, pins the Guide's featured run to a specific
	// engagement (skips the scan). Set from Config.FeaturedEngagementID.
	featuredPin string

	// launchStore backs the dual-control launch console. nil (default)
	// = console disabled. insecureBrowserSigning permits a demo-only
	// server-side approver sign path (gated like uiInsecureCookie).
	launchStore            launchstore.Store
	insecureBrowserSigning bool

	// ragLicenseAllowlist is the license filter applied to RAG
	// snippets before they enter the engagement chain. Empty (any)
	// is fine for R&D; production sets ["apache-2.0", "cc-by",
	// "cc0", "mit"] to keep AO-reviewable provenance only.
	ragLicenseAllowlist []string

	// tsa, when set, drives the per-engagement audit-chain anchor
	// goroutine. nil disables auto-anchoring (operators can still
	// stamp post-engagement via auspex-audit anchor).
	tsa audit.TSA

	// tsaAnchorInterval is how often anchorLoop stamps each active
	// engagement's chain head when tsa is non-nil.
	tsaAnchorInterval time.Duration

	// anchorStop signals the auto-anchor goroutine to terminate
	// during graceful shutdown. Buffered? No -- close() is the
	// signal; recv on a closed channel always succeeds.
	anchorStop chan struct{}

	// anchorWG tracks active anchor goroutines for graceful shutdown.
	anchorWG sync.WaitGroup

	// startedAt is the wall-clock instant the Server was constructed.
	// Used by /v1/health to surface uptime as a human-readable string.
	startedAt time.Time

	// enableTreeSearch / enableVerifier / enableReflexion: v0.6 Agent
	// Lift Round 2 opt-in toggles. Propagated from ServerConfig at
	// construction; consumed by handleRunEngagement when building the
	// per-request Strategist + Runner.
	enableTreeSearch bool
	enableVerifier   bool
	enableReflexion  bool
	alwaysBestOfN    bool
	stepTimeout      time.Duration
	reasoningBudget  int

	// reflexionBank, when enableReflexion is true, is the singleton
	// per-control-plane bank shared across all engagements. Each
	// engagement's lessons stay isolated inside the bank's per-id map.
	reflexionBank *agent.ReflexionBank

	logger *log.Logger
}

// ServerConfig is the configuration for a Server.
type ServerConfig struct {
	// EngagementStore is the SQLiteStore for engagement persistence.
	EngagementStore *engagement.SQLiteStore

	// AuditRegistry resolves the per-engagement audit Writer. Required.
	// Production deployments use audit.NewDiskRegistry to get
	// per-engagement chains; legacy single-chain deployments may pass
	// audit.NewSharedRegistry around an existing Writer.
	AuditRegistry audit.Registry

	// OperatorPub verifies signed engagement.signet.yaml policies.
	OperatorPub ed25519.PublicKey

	// ApproverKeys maps approver identifier to ed25519 public key for
	// commitment receipt verification.
	ApproverKeys map[string]ed25519.PublicKey

	// AuthTokens maps bearer-token strings to operator identifier.
	AuthTokens map[string]string

	// WrapperRegistry holds tool wrappers available for invocation.
	// Optional: if nil, /invoke returns 503.
	WrapperRegistry *wrapper.Registry

	// EvidenceRoot is the parent directory under which per-engagement /
	// per-invocation evidence bundles are written.
	EvidenceRoot string

	// CleanupStore (optional) auto-registers artifacts produced by
	// wrapper invocations. If nil, ProducedArtifacts are ignored.
	CleanupStore cleanup.Store

	// EvidenceKeyRegistry (optional) generates per-engagement evidence
	// keys at engagement creation. PR 2.1 will require this for the
	// AES-GCM encryption layer; v0.x leaves it optional so existing
	// tests and demos work unchanged.
	EvidenceKeyRegistry evidence.KeyRegistry

	// AmendmentStore (optional) persists proposed/signed/applied
	// amendments per engagement. When nil, /ui/engagements/{id}/amendments
	// returns 503.
	AmendmentStore amendmentstore.Store

	// LLMClient (optional) is the rigrun-or-stub client that
	// powers the agent /run endpoint. When nil, /run is disabled
	// (503). Stubs let CI exercise the agent path without rigrun.
	LLMClient llm.Client

	// RAGRetriever (optional) wires Phase 3 retrieval-augmented
	// generation into the Strategist. When nil, the Strategist
	// runs unchanged. Production deployments pass a
	// rag.KeywordRetriever loaded from --rag-corpus.
	RAGRetriever rag.Retriever

	// RAGLicenseAllowlist (optional) constrains which corpus
	// licenses may surface into the engagement chain. Empty (any).
	RAGLicenseAllowlist []string

	// UIInsecureCookie, when true, drops the Secure flag on the UI
	// session cookie so the web UI works over plain HTTP on a trusted
	// network (e.g. a Tailscale tailnet, where transport is already
	// encrypted but the app sees http). Dev/demo only — production
	// serves the UI behind TLS and leaves this false.
	UIInsecureCookie bool

	// AnswerKeyPath optionally points at a {sample_id: canonical_flag}
	// JSON map (built by python/sft/cybench_answer_keys.py). When set,
	// the scoreboard cross-checks each cybench engagement's captured
	// flags against ground truth and reports a distinct-verified-tasks
	// count. Empty (default) leaves the cross-check off.
	AnswerKeyPath string

	// LaunchStore optionally backs the dual-control launch console.
	// nil (default) leaves the console disabled. InsecureBrowserSigning
	// enables a demo-only server-side approver sign path; production
	// leaves it false and approvers sign out-of-band via the CLI.
	LaunchStore            launchstore.Store
	InsecureBrowserSigning bool

	// FeaturedEngagementID, when set, pins the Guide's "Watch a real run"
	// front door to a specific engagement instead of auto-scanning for a
	// captured flag. Use it to land first-time viewers on the most
	// compelling win (e.g. an HTB{...} capture) deterministically. Empty
	// (default) falls back to the scan-for-a-meaty-flag heuristic.
	FeaturedEngagementID string

	// RAGCorpusPath + RAGExcludeContains (optional) record where the
	// RAG corpus was loaded from so POST /v1/rag/reload can re-read it
	// without a process restart. When RAGCorpusPath is empty, reload
	// returns 409 (no file-backed corpus to reload).
	RAGCorpusPath      string
	RAGExcludeContains []string

	// TSA (optional) is the timestamp authority used for periodic
	// audit-chain anchoring during active engagements. When set, the
	// server runs a per-engagement anchor goroutine that stamps the
	// chain head every TSAAnchorInterval. nil disables auto-anchoring
	// (operators can still anchor post-engagement via auspex-audit).
	//
	// Federally-defensible: RFC 3161 anchoring proves no entries
	// existed before the stamp without TSA complicity -- the legally-
	// defensible chain primitive federal AOs ask about (per
	// docs/HARMBENCH-RATIONALE.md three-question framing).
	TSA audit.TSA

	// EnableTreeSearch turns on Strategist.UseTreeSearch for every
	// /run-built Runner. v0.6 Agent Lift Round 2 opt-in. Default off
	// to preserve v0.5.3 reproducibility.
	EnableTreeSearch bool

	// StepTimeout, when > 0, bounds every wrapper invocation on every
	// /run-built Runner (set as Runner.StepTimeout). Throughput fix:
	// reaps slow/hung docker exec so the strictly-sequential plan loop
	// (and the task's LLM slot) is not frozen on one step. Zero =
	// per-wrapper defaults (legacy behavior).
	StepTimeout time.Duration

	// ReasoningBudget, when > 0, opts every /run-built Strategist into
	// bounded thinking mode (Strategist.ReasoningBudget). Capability
	// lever for reasoning-heavy tasks; trades the hard guided-grammar
	// guarantee for model reasoning. Zero = production default
	// (thinking-off + grammar).
	ReasoningBudget int

	// EnableVerifier turns on the pre-execution Verifier review pass
	// for every /run-built Runner. v0.6 Agent Lift Round 2 opt-in.
	// Default off.
	EnableVerifier bool

	// EnableReflexion turns on the per-engagement Reflexion bank
	// prompt-prep injection for every /run-built Runner. v0.6 Agent
	// Lift Round 2 opt-in. Default off. The same bank instance is
	// shared across all engagements on this control plane.
	EnableReflexion bool

	// AlwaysBestOfN forces Best-of-N candidate sampling on every
	// Strategist Propose call, not just stuck-state retries. v0.6 L2
	// opt-in. Default off. Pairs with the rc11 EvidenceClass gate.
	AlwaysBestOfN bool

	// TSAAnchorInterval is how often to stamp the chain head when TSA
	// is set. Defaults to 60 seconds when TSA is non-nil + interval
	// is zero. Set to 0 with non-nil TSA = use the default.
	TSAAnchorInterval time.Duration

	// Logger; defaults to stderr.
	Logger *log.Logger
}

// New constructs a Server from configuration.
func New(cfg ServerConfig) (*Server, error) {
	if cfg.EngagementStore == nil {
		return nil, errors.New("ServerConfig: EngagementStore required")
	}
	if cfg.AuditRegistry == nil {
		return nil, errors.New("ServerConfig: AuditRegistry required")
	}
	if len(cfg.OperatorPub) != ed25519.PublicKeySize {
		return nil, errors.New("ServerConfig: OperatorPub required (PKIX-encoded ed25519)")
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	// Default TSA anchor interval = 60s when TSA is set + interval is zero.
	if cfg.TSA != nil && cfg.TSAAnchorInterval == 0 {
		cfg.TSAAnchorInterval = 60 * time.Second
	}
	// Optional scoreboard answer-key cross-check. Empty path = off.
	answerKeys, err := loadAnswerKeys(cfg.AnswerKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load answer keys: %w", err)
	}
	s := &Server{
		cfg:                    cfg,
		store:                  cfg.EngagementStore,
		auditRegistry:          cfg.AuditRegistry,
		gates:                  map[string]*gate.Gate{},
		approverKeys:           cfg.ApproverKeys,
		operatorPub:            cfg.OperatorPub,
		authTokens:             cfg.AuthTokens,
		sessions:               newSessionStore(),
		wrapperRegistry:        cfg.WrapperRegistry,
		evidenceRoot:           cfg.EvidenceRoot,
		cleanupStore:           cfg.CleanupStore,
		evidenceKeys:           cfg.EvidenceKeyRegistry,
		amendments:             cfg.AmendmentStore,
		llmClient:              cfg.LLMClient,
		ragRetriever:           cfg.RAGRetriever,
		ragLicenseAllowlist:    cfg.RAGLicenseAllowlist,
		ragCorpusPath:          cfg.RAGCorpusPath,
		ragExclude:             cfg.RAGExcludeContains,
		uiInsecureCookie:       cfg.UIInsecureCookie,
		answerKeys:             answerKeys,
		launchStore:            cfg.LaunchStore,
		insecureBrowserSigning: cfg.InsecureBrowserSigning,
		featuredPin:            cfg.FeaturedEngagementID,
		tsa:                    cfg.TSA,
		tsaAnchorInterval:      cfg.TSAAnchorInterval,
		anchorStop:             make(chan struct{}),
		startedAt:              time.Now().UTC(),
		enableTreeSearch:       cfg.EnableTreeSearch,
		enableVerifier:         cfg.EnableVerifier,
		enableReflexion:        cfg.EnableReflexion,
		alwaysBestOfN:          cfg.AlwaysBestOfN,
		stepTimeout:            cfg.StepTimeout,
		reasoningBudget:        cfg.ReasoningBudget,
		logger:                 cfg.Logger,
	}
	if cfg.EnableReflexion {
		s.reflexionBank = agent.NewReflexionBank()
	}
	return s, nil
}

// Handler returns the HTTP handler for the control plane.
//
// Wraps the route mux with auth and logging middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public endpoints (no auth)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /v1/health", s.handleDetailedHealth)
	mux.HandleFunc("GET /v1/version", s.handleVersion)

	// Authenticated endpoints
	mux.Handle("POST /v1/engagements", s.authMiddleware(http.HandlerFunc(s.handleCreateEngagement)))
	mux.Handle("GET /v1/engagements", s.authMiddleware(http.HandlerFunc(s.handleListEngagements)))
	mux.Handle("GET /v1/engagements/{id}", s.authMiddleware(http.HandlerFunc(s.handleGetEngagement)))
	mux.Handle("POST /v1/engagements/{id}/transition", s.authMiddleware(http.HandlerFunc(s.handleTransitionEngagement)))
	mux.Handle("POST /v1/engagements/{id}/evaluate", s.authMiddleware(http.HandlerFunc(s.handleEvaluate)))
	mux.Handle("POST /v1/engagements/{id}/invoke", s.authMiddleware(http.HandlerFunc(s.handleInvoke)))
	mux.Handle("POST /v1/engagements/{id}/run", s.authMiddleware(http.HandlerFunc(s.handleRunEngagement)))
	mux.Handle("POST /v1/rag/reload", s.authMiddleware(http.HandlerFunc(s.handleRAGReload)))
	mux.Handle("GET /v1/engagements/{id}/replay", s.authMiddleware(http.HandlerFunc(s.handleReplayJSON)))

	// Web UI
	mux.HandleFunc("GET /ui/login", s.handleUILoginGet)
	mux.HandleFunc("POST /ui/login", s.handleUILoginPost)
	mux.HandleFunc("POST /ui/logout", s.handleUILogoutPost)
	mux.HandleFunc("GET /ui", s.handleUIRoot)
	mux.Handle("GET /ui/benchmark", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIBenchmark)))
	mux.Handle("GET /ui/engagements", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIEngagements)))
	mux.Handle("GET /ui/engagements/{id}", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIEngagementDetail)))
	mux.Handle("POST /ui/engagements/{id}/transition", s.uiAuthMiddleware(http.HandlerFunc(s.handleUITransitionPost)))
	mux.Handle("POST /ui/engagements/{id}/invoke", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIInvokePost)))
	mux.Handle("GET /ui/engagements/{id}/amendments", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIAmendments)))
	mux.Handle("POST /ui/engagements/{id}/amendments", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIAmendmentsPost)))
	mux.Handle("GET /ui/engagements/{id}/run", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIRunPage)))
	mux.Handle("GET /ui/engagements/{id}/replay", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIReplay)))
	mux.Handle("GET /ui/engagements/{id}/replay.json", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIReplayJSON)))

	// Launch console (dual-control approve-to-sign)
	mux.Handle("GET /ui/launch", s.uiAuthMiddleware(http.HandlerFunc(s.handleUILaunchList)))
	mux.Handle("GET /ui/engagements/{id}/launch", s.uiAuthMiddleware(http.HandlerFunc(s.handleUILaunchPage)))
	mux.Handle("POST /ui/engagements/{id}/launch", s.uiAuthMiddleware(http.HandlerFunc(s.handleUILaunchPost)))
	mux.Handle("POST /ui/launch/{rid}/approve", s.uiAuthMiddleware(http.HandlerFunc(s.handleUILaunchApprove)))
	mux.Handle("POST /ui/launch/{rid}/execute", s.uiAuthMiddleware(http.HandlerFunc(s.handleUILaunchExecute)))
	mux.Handle("POST /ui/launch/{rid}/withdraw", s.uiAuthMiddleware(http.HandlerFunc(s.handleUILaunchWithdraw)))

	// Getting-started tutorial / friendly front door
	mux.Handle("GET /ui/guide", s.uiAuthMiddleware(http.HandlerFunc(s.handleUIGuide)))

	// Logging + recovery wraps everything
	return s.loggingMiddleware(s.recoveryMiddleware(mux))
}

// ServeHTTP implements http.Handler so a Server can be served directly.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Handler().ServeHTTP(w, r)
}

// --- middleware ---

// authContextKey is the request-context key for the authenticated identity.
type authContextKey struct{}

// authMiddleware enforces Authorization: Bearer <token>.
//
// On success, attaches the operator identity to the request context.
// On failure, returns 401 with structured error.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
			writeError(w, http.StatusUnauthorized, "missing_bearer", "Authorization: Bearer <token> required")
			return
		}
		token := header[len(prefix):]
		// MED-1 mitigation (pentest 2026-05-23, Vexera): Go map lookup
		// is not constant-time. Combined with absence of rate limiting,
		// timing-channel brute force is request-count-bounded, not
		// time-bounded. Iterate the configured token set and use
		// subtle.ConstantTimeCompare per candidate. Cost is O(N)
		// where N = number of configured tokens (small in practice,
		// single-digit operator count), still fast enough for hot
		// paths. The bigger structural fix is per-IP rate limiting
		// on /v1/* (tracked separately).
		identity, ok := lookupTokenConstantTime(s.authTokens, token)
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid_token", "bearer token not recognized")
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey{}, identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// lookupTokenConstantTime walks the configured-token set and uses
// subtle.ConstantTimeCompare against each candidate. Returns the
// matched identity and ok=true on hit; "", false on miss. Always
// iterates the FULL map (no early-exit on first comparator) so the
// timing is constant regardless of which token (if any) matches.
//
// Defensive against MED-1 (pentest 2026-05-23). Pre-hashing tokens
// at registration is a stronger fix (compare fixed-size hashes
// instead of variable-length tokens); tracked as follow-up.
func lookupTokenConstantTime(tokens map[string]string, presented string) (string, bool) {
	presentedBytes := []byte(presented)
	var matchedIdentity string
	matched := false
	for stored, identity := range tokens {
		storedBytes := []byte(stored)
		// ConstantTimeCompare needs equal-length slices; if lengths
		// differ the result is 0 (no match), and the comparison itself
		// still runs in constant time over the shorter length.
		if len(storedBytes) == len(presentedBytes) &&
			subtle.ConstantTimeCompare(storedBytes, presentedBytes) == 1 {
			// Do NOT break -- continue the loop so total iterations
			// equal len(tokens). Branch sets matched state once.
			if !matched {
				matchedIdentity = identity
				matched = true
			}
		}
	}
	return matchedIdentity, matched
}

// callerFromContext extracts the authenticated identity from a request context.
func callerFromContext(ctx context.Context) string {
	v, _ := ctx.Value(authContextKey{}).(string)
	return v
}

// resolveEvidenceKey returns the per-engagement evidence-bundle
// encryption key for engagementID, or nil if no key is configured for
// the engagement. The two no-op cases — (a) no KeyRegistry on the
// server, (b) engagement record's EvidenceKeyRef is empty — both
// return (nil, nil) so call sites can write evidence unencrypted
// without special-casing.
func (s *Server) resolveEvidenceKey(ctx context.Context, engagementID string) ([]byte, error) {
	if s.evidenceKeys == nil {
		return nil, nil
	}
	eng, err := s.store.Get(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("engagement: %w", err)
	}
	if eng.EvidenceKeyRef == "" {
		return nil, nil
	}
	return s.evidenceKeys.Resolve(eng.EvidenceKeyRef)
}

// appendAudit resolves the per-engagement Writer from the registry and
// appends entry. If the registry is nil (no audit configured), the call
// is a no-op. Returns the registry's error so the caller can decide
// whether to log or fail the request.
func (s *Server) appendAudit(engagementID string, entry audit.Entry) error {
	if s.auditRegistry == nil {
		return nil
	}
	w, err := s.auditRegistry.For(engagementID)
	if err != nil {
		return err
	}
	if entry.EngagementID == "" {
		entry.EngagementID = engagementID
	}
	_, err = w.Append(entry)
	return err
}

// loggingMiddleware logs each request with method, path, status, duration.
func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(ww, r)
		s.logger.Printf("%s %s -> %d (%s)",
			r.Method, r.URL.Path, ww.status, time.Since(start))
	})
}

type statusCapturingWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// recoveryMiddleware turns panics into 500 errors instead of crashing the server.
func (s *Server) recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Printf("PANIC %s %s: %v", r.Method, r.URL.Path, rec)
				writeError(w, http.StatusInternalServerError,
					"internal", "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// --- response helpers ---

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, ErrorResponse{Error: code, Message: message})
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return fmt.Errorf("empty body")
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// --- gate cache ---

// gateFor returns the cached Gate for an engagement, loading it on first use.
func (s *Server) gateFor(engagementID, policyContent string) (*gate.Gate, error) {
	s.gateMu.RLock()
	g, ok := s.gates[engagementID]
	s.gateMu.RUnlock()
	if ok {
		return g, nil
	}

	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	// Re-check under write lock
	if g, ok := s.gates[engagementID]; ok {
		return g, nil
	}

	// Load from policy content (caller passes the signed policy bytes).
	g, err := s.loadGateFromPolicy(policyContent, s.operatorPub)
	if err != nil {
		return nil, fmt.Errorf("load gate for %s: %w", engagementID, err)
	}
	s.gates[engagementID] = g
	return g, nil
}

// buildVerifier returns the default v0.6 Verifier chain (Placeholder
// + TargetInScope) when EnableVerifier is true. Returns nil otherwise
// so the Runner falls through to v0.5.3 single-Propose behavior.
// Federally-defensible: deterministic chain, no LLM-as-judge here;
// every check is a rule-based filter consumable from the audit chain.
func (s *Server) buildVerifier() *agent.Verifier {
	if !s.enableVerifier {
		return nil
	}
	return agent.NewVerifier(
		agent.PlaceholderTokenCheck{},
		agent.SolverFlagShapedCheck{},
		// TargetInScopeCheck left without CIDRs at this layer; the
		// per-engagement policy already enforces scope. v0.7 will wire
		// the policy's authorized CIDRs into this check so the verifier
		// surfaces "out-of-policy IP in plan" issues pre-execution.
	)
}

// lookupGate is the v0.6 persistent-gate-cache entry point used by every
// /v1/engagements/{id}/{evaluate,invoke,run} handler. Two-tier lookup:
//
//  1. In-memory cache (s.gates) -- the fast path; gate built once per
//     control-plane lifetime per engagement.
//  2. Engagement store fallback -- on cache miss, look up the engagement
//     record + its persisted PolicyContent, then rebuild + cache the gate.
//     Closes the "gate cache lost on restart" caveat from v0.5.x: a
//     restarted control plane no longer requires operators to re-POST
//     every active engagement.
//
// Returns ErrGateNotLoaded when the engagement exists but its
// PolicyContent is empty (predates the persistent-cache lifecycle) AND
// the in-memory cache is empty. Callers surface this as a 503 with the
// recovery-procedure message.
func (s *Server) lookupGate(ctx context.Context, engagementID string) (*gate.Gate, error) {
	s.gateMu.RLock()
	g, ok := s.gates[engagementID]
	s.gateMu.RUnlock()
	if ok {
		return g, nil
	}

	// Fall through to store. The engagement record's PolicyContent is
	// the source of truth for the gate definition.
	eng, err := s.store.Get(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("lookup engagement %s: %w", engagementID, err)
	}
	if eng == nil || eng.PolicyContent == "" {
		// Either the engagement doesn't exist, or it predates persistent
		// cache lifecycle. In both cases the caller should treat it the
		// same: gate not loaded; recovery is to re-POST the policy.
		return nil, ErrGateNotLoaded
	}

	// Rehydrate via gateFor (which handles the double-checked-lock
	// caching). gateFor refuses concurrent loads via its write lock.
	return s.gateFor(engagementID, eng.PolicyContent)
}

// ErrGateNotLoaded is returned by lookupGate when an engagement's gate
// can't be produced from cache or store. The control-plane handlers
// translate this into HTTP 503 gate_not_loaded.
var ErrGateNotLoaded = errors.New("gate not loaded")
