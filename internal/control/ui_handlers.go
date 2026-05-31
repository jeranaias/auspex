package control

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/thornveil-ai/auspex/internal/amendmentstore"
	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/cleanup"
	"github.com/thornveil-ai/auspex/internal/commitment"
	"github.com/thornveil-ai/auspex/internal/control/ui"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/policy"
	"github.com/thornveil-ai/auspex/internal/report"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// SessionCookieName is the auth cookie used by the web UI.
const SessionCookieName = "auspex_session"

// templateData is passed to every page template.
type templateData struct {
	Title    string
	Operator string
	Version  string
	Flash    *Flash

	// page-specific:
	Engagement           *EngagementResponse
	Engagements          []EngagementResponse
	Transitions          []report.StateTransition
	Invocations          []report.InvocationSummary
	GateActivity         report.GateActivitySummary
	AvailableTransitions []string
	CleanupPending       []cleanup.Record
	Wrappers             []wrapper.Descriptor
	AuditChainStatus     string
	AuditChainEntries    uint64
	InvokeResult         *uiInvokeResult
	Amendments           []amendmentstore.Record
	AmendmentShapes      []string
	AmendmentReceipts    []policy.AmendmentReceipt

	// Scoreboard (GET /ui/benchmark):
	BenchSummary *BenchSummary
	BenchRows    []BenchRow

	// Kill-chain replay (GET /ui/engagements/{id}/replay):
	Replay *ReplayView

	// Launch console (GET/POST /ui/engagements/{id}/launch, /ui/launch):
	Launch        *launchView
	LaunchPending []launchPendingRow

	// Getting-started tutorial (GET /ui/guide):
	Guide *guideView
}

// uiInvokeResult is the post-invoke flash payload rendered on the detail page.
type uiInvokeResult struct {
	Decision     string
	Reason       string
	Check        string
	Tool         string
	Target       string
	InvocationID string
	ExitCode     int
	FindingCount int
	BundleHash   string
}

// Flash is a one-shot UI message (success or error) shown after an action.
type Flash struct {
	Level   string // "success" | "error"
	Message string
}

// renderTemplate parses the layout and the named page, executes against data.
func (s *Server) renderTemplate(w http.ResponseWriter, page string, data templateData) {
	if data.Version == "" {
		data.Version = Version
	}

	tmpl, err := template.New("").
		Funcs(template.FuncMap{
			"fmtTime": func(t time.Time) string {
				if t.IsZero() {
					return "—"
				}
				return t.UTC().Format("2006-01-02 15:04:05Z")
			},
			"abbrev": func(s string) string {
				if len(s) <= 16 {
					return s
				}
				return s[:16] + "…"
			},
			"mod": func(a, b int) int {
				if b == 0 {
					return 0
				}
				return a % b
			},
			// humanTitle / humanSub render an engagement id as a
			// plain-language task name + type for the control pages.
			"humanTitle": func(id string) string { t, _ := engagementDisplay(id); return t },
			"humanSub":   func(id string) string { _, s := engagementDisplay(id); return s },
		}).
		ParseFS(ui.Templates, "templates/layout.html", "templates/"+page)
	if err != nil {
		http.Error(w, "template parse: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		s.logger.Printf("template execute: %v", err)
	}
}

// uiAuthMiddleware reads the session cookie; redirects to /ui/login on miss.
//
// HIGH-2 mitigation (Vexera pentest 2026-05-23): the cookie value is
// now an opaque session ID (32 random bytes, base64-url), not the
// bearer token. Lookup goes session-ID -> bearer-token via the
// server-side sessionStore. Capturing the cookie no longer leaks
// the bearer credential.
//
// Also: state-changing POSTs are gated by originAllowed() as a
// CSRF-mitigation layer (HIGH-2 part 2). Long-term fix is a full
// per-request CSRF token middleware; queued separate PR.
func (s *Server) uiAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(SessionCookieName)
		if err != nil || c.Value == "" {
			http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
			return
		}
		// HIGH-2: cookie value is an opaque session ID. Look up the
		// bearer-token server-side via sessions.
		token, ok := s.sessions.Lookup(c.Value)
		if !ok {
			http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
			return
		}
		// MED-1: constant-time bearer compare (still applies to the
		// server-side bearer, even though the cookie no longer holds it).
		identity, authed := lookupTokenConstantTime(s.authTokens, token)
		if !authed {
			http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
			return
		}
		// HIGH-2 CSRF defense layer: same-origin check on state-changing
		// requests. Browsers attach Origin on POST/PUT/PATCH/DELETE in
		// modern clients; the helper accepts GET/HEAD/OPTIONS without
		// origin check. See internal/control/session.go::originAllowed.
		if !originAllowed(r) {
			http.Error(w, "cross-origin request refused (HIGH-2 mitigation)", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey{}, identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// --- handlers ---

func (s *Server) handleUIRoot(w http.ResponseWriter, r *http.Request) {
	// Land first-timers on the plain-language guide, not the raw engagements
	// table — a non-technical user should see what the tool is and a clear
	// next step, not a wall of cryptic IDs.
	http.Redirect(w, r, "/ui/guide", http.StatusSeeOther)
}

func (s *Server) handleUILoginGet(w http.ResponseWriter, _ *http.Request) {
	s.renderTemplate(w, "login.html", templateData{Title: "Sign in"})
}

func (s *Server) handleUILoginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	token := r.FormValue("token")
	// MED-1 mitigation (pentest 2026-05-23): constant-time lookup.
	if _, ok := lookupTokenConstantTime(s.authTokens, token); !ok {
		s.renderTemplate(w, "login.html", templateData{
			Title: "Sign in",
			Flash: &Flash{Level: "error", Message: "Invalid token"},
		})
		return
	}
	// HIGH-2 mitigation (Vexera pentest 2026-05-23):
	// - Mint an OPAQUE session ID server-side; cookie carries the ID,
	//   not the bearer token. Cookie capture no longer leaks the bearer.
	// - Secure flag (cookie only attached on HTTPS).
	// - HttpOnly (JS can't read it -- XSS can't exfiltrate).
	// - SameSite=Strict (browser never attaches it to cross-site requests).
	// - 1h lifetime (was 8h), reduces window for captured-cookie abuse.
	sessionLifetime := 1 * time.Hour
	sessionID, _, err := s.sessions.Mint(token, sessionLifetime)
	if err != nil {
		http.Error(w, "session mint failed", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sessionID,
		Path:     "/",
		Secure:   !s.uiInsecureCookie,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionLifetime / time.Second),
	})
	http.Redirect(w, r, "/ui/engagements", http.StatusSeeOther)
}

func (s *Server) handleUILogoutPost(w http.ResponseWriter, r *http.Request) {
	// HIGH-2: revoke the server-side session entry on logout so a
	// stolen cookie can't be replayed for the remaining MaxAge.
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		s.sessions.Revoke(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		Secure:   !s.uiInsecureCookie,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/ui/login", http.StatusSeeOther)
}

func (s *Server) handleUIEngagements(w http.ResponseWriter, r *http.Request) {
	engs, err := s.store.List(r.Context())
	if err != nil {
		http.Error(w, "list: "+err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]EngagementResponse, len(engs))
	for i, e := range engs {
		out[i] = engagementToResponse(&e)
	}
	s.renderTemplate(w, "engagements.html", templateData{
		Title:       "Engagements",
		Operator:    callerFromContext(r.Context()),
		Engagements: out,
	})
}

func (s *Server) handleUIEngagementDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	eng, err := s.store.Get(r.Context(), id)
	if errors.Is(err, engagement.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "get: "+err.Error(), http.StatusInternalServerError)
		return
	}

	resp := engagementToResponse(eng)
	td := templateData{
		Title:                "Engagement " + id,
		Operator:             callerFromContext(r.Context()),
		Engagement:           &resp,
		AvailableTransitions: availableTransitions(eng.State),
	}

	// Audit chain: pull engagement-specific timeline + invocations +
	// gate activity via the registry-aware report builder.
	if s.auditRegistry != nil {
		opts := report.BuildOptions{
			Store:         s.store,
			AuditRegistry: s.auditRegistry,
			EvidenceRoot:  s.evidenceRoot,
			EvidenceKeys:  s.evidenceKeys,
		}
		rep, err := report.Build(r.Context(), id, opts)
		if err == nil {
			td.Transitions = rep.StateTimeline
			td.Invocations = rep.Invocations
			td.GateActivity = rep.GateActivity
			td.AuditChainEntries = rep.AuditChain.EntryCount
			switch {
			case rep.AuditChain.Verified:
				td.AuditChainStatus = "verified"
			case rep.AuditChain.VerifyDetail != "":
				td.AuditChainStatus = "fail: " + rep.AuditChain.VerifyDetail
			default:
				td.AuditChainStatus = "unverified"
			}
		} else {
			s.logger.Printf("warn: report.Build for UI: %v", err)
			td.AuditChainStatus = "error: " + err.Error()
		}
	}

	// Cleanup pending
	if s.cleanupStore != nil {
		pending, err := s.cleanupStore.PendingForEngagement(r.Context(), id)
		if err == nil {
			td.CleanupPending = pending
		}
	}

	// Wrapper picker (only when engagement is active)
	if eng.State == engagement.StateActive && s.wrapperRegistry != nil {
		td.Wrappers = s.wrapperRegistry.List()
	}

	// Flash from query string (e.g., after invoke redirect)
	if q := r.URL.Query(); q.Get("decision") != "" {
		td.InvokeResult = &uiInvokeResult{
			Decision:     q.Get("decision"),
			Reason:       q.Get("reason"),
			Check:        q.Get("check"),
			Tool:         q.Get("tool"),
			Target:       q.Get("target"),
			InvocationID: q.Get("invocation_id"),
		}
		if v := q.Get("exit_code"); v != "" {
			fmt.Sscanf(v, "%d", &td.InvokeResult.ExitCode)
		}
		if v := q.Get("finding_count"); v != "" {
			fmt.Sscanf(v, "%d", &td.InvokeResult.FindingCount)
		}
		td.InvokeResult.BundleHash = q.Get("bundle_hash")
	}

	s.renderTemplate(w, "engagement_detail.html", td)
}

// handleUIInvokePost runs the gate + wrapper for a form submission.
//
// Mirrors handleInvoke (REST) minus JSON envelope. On gate refuse/escalate,
// redirects back with decision in query string (no execute). On allow,
// executes wrapper, writes evidence, registers cleanup artifacts, and
// audits both gate decision and invocation.
func (s *Server) handleUIInvokePost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	eng, err := s.store.Get(r.Context(), id)
	if errors.Is(err, engagement.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "get: "+err.Error(), http.StatusInternalServerError)
		return
	}
	switch eng.State {
	case engagement.StateActive, engagement.StateAmendmentPending:
		// OK — let AmendmentInFlightCheck inside the gate decide
		// per-request.
	default:
		http.Redirect(w, r, "/ui/engagements/"+id+
			"?decision=refuse&reason=engagement_not_active",
			http.StatusSeeOther)
		return
	}
	if s.wrapperRegistry == nil {
		http.Redirect(w, r, "/ui/engagements/"+id+
			"?decision=refuse&reason=wrappers_disabled",
			http.StatusSeeOther)
		return
	}

	tool := r.FormValue("tool")
	target := r.FormValue("target")
	if tool == "" || target == "" {
		http.Redirect(w, r, "/ui/engagements/"+id+
			"?decision=refuse&reason=missing_tool_or_target",
			http.StatusSeeOther)
		return
	}

	wp, ok := s.wrapperRegistry.Get(tool)
	if !ok {
		http.Redirect(w, r, "/ui/engagements/"+id+
			"?decision=refuse&reason=unknown_tool&tool="+tool,
			http.StatusSeeOther)
		return
	}

	// Gate must already be loaded (engagement was authorized via REST in v0.1).
	s.gateMu.RLock()
	g, gateLoaded := s.gates[id]
	s.gateMu.RUnlock()
	if !gateLoaded {
		http.Redirect(w, r, "/ui/engagements/"+id+
			"?decision=refuse&reason=gate_not_loaded",
			http.StatusSeeOther)
		return
	}

	caller := callerFromContext(r.Context())
	at := time.Now().UTC()
	if v := r.FormValue("at"); v != "" {
		// Advanced field; tolerate parse errors silently and fall back to now.
		if parsed, err := time.Parse(time.RFC3339, v); err == nil {
			at = parsed
		}
	}
	gateReq := gate.Request{
		Target:              target,
		Tool:                tool,
		Caller:              caller,
		Action:              r.FormValue("action"),
		Category:            gate.Category(formOr(r, "category", wp.Category())),
		RiskTier:            gate.RiskTier(formOr(r, "risk_tier", wp.RiskTier())),
		CallerClearance:     r.FormValue("clearance"),
		BurnClass:           wp.BurnClass(),
		ApproverKeys:        s.approverKeys,
		Commitments:         []*commitment.Receipt{},
		At:                  at,
		AmendmentPending:    eng.State == engagement.StateAmendmentPending,
		AmendmentProposedAt: eng.StateChangedAt,
	}

	result := g.Evaluate(gateReq)

	auditOutcome := audit.OutcomeAllow
	switch result.Decision {
	case gate.DecisionRefuse:
		auditOutcome = audit.OutcomeRefuse
	case gate.DecisionEscalate:
		auditOutcome = audit.OutcomeEscalate
	}
	if err := s.appendAudit(id, audit.Entry{
		Kind:    audit.KindCheckResult,
		Stage:   audit.StageAdmission,
		Check:   result.Check,
		Outcome: auditOutcome,
		Detail: map[string]any{
			"target":   target,
			"tool":     tool,
			"category": string(gateReq.Category),
			"caller":   caller,
			"reason":   result.Reason,
			"source":   "ui",
		},
	}); err != nil {
		s.logger.Printf("warn: audit gate decision: %v", err)
	}

	if result.Decision != gate.DecisionAllow {
		q := url.Values{}
		q.Set("decision", string(result.Decision))
		q.Set("reason", result.Reason)
		q.Set("check", result.Check)
		q.Set("tool", tool)
		q.Set("target", target)
		http.Redirect(w, r, "/ui/engagements/"+id+"?"+q.Encode(),
			http.StatusSeeOther)
		return
	}

	invocationID, err := newInvocationID()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	evidenceRoot := s.evidenceRoot
	if evidenceRoot == "" {
		evidenceRoot = "evidence"
	}
	evidenceDir := filepath.Join(evidenceRoot, id, invocationID)

	encKey, err := s.resolveEvidenceKey(r.Context(), id)
	if err != nil {
		s.logger.Printf("ui invoke: resolve evidence key: %v", err)
		http.Redirect(w, r, "/ui/engagements/"+id+
			"?decision=refuse&reason=evidence_key_resolve&tool="+tool,
			http.StatusSeeOther)
		return
	}

	inv := wrapper.Invocation{
		EngagementID:  id,
		InvocationID:  invocationID,
		Target:        target,
		Operator:      caller,
		EvidenceDir:   evidenceDir,
		Timeout:       60 * time.Second,
		EncryptionKey: encKey,
	}

	ctx, cancel := context.WithTimeout(r.Context(), inv.Timeout)
	defer cancel()

	out, err := wp.Execute(ctx, inv)
	if err != nil {
		s.logger.Printf("ui invoke execute: %v", err)
		http.Redirect(w, r, "/ui/engagements/"+id+
			"?decision=refuse&reason=execute_failed&tool="+tool,
			http.StatusSeeOther)
		return
	}

	manifest, err := wrapper.WriteEvidence(evidenceDir, inv, out, tool)
	if err != nil {
		s.logger.Printf("ui invoke evidence: %v", err)
	}

	if manifest != nil {
		if err := s.appendAudit(id, audit.Entry{
			Kind:    audit.KindToolInvocation,
			Stage:   audit.StageRecord,
			Outcome: audit.OutcomeRecord,
			Detail: map[string]any{
				"tool":          tool,
				"target":        target,
				"invocation_id": invocationID,
				"exit_code":     out.ExitCode,
				"finding_count": len(out.Findings),
				"bundle_hash":   manifest.BundleHash,
				"evidence_dir":  evidenceDir,
				"source":        "ui",
			},
		}); err != nil {
			s.logger.Printf("warn: audit invocation: %v", err)
		}
	}

	if s.cleanupStore != nil {
		for _, pa := range out.ProducedArtifacts {
			rec := cleanup.Record{
				EngagementID:          id,
				Kind:                  cleanup.ArtifactKind(pa.Kind),
				ScopeHandle:           pa.ScopeHandle,
				ProducedByInvocation:  invocationID,
				CleanupMethod:         pa.CleanupMethod,
				VerificationPredicate: pa.VerificationPredicate,
				RequiredFor:           triggersFromStrings(pa.RequiredFor),
			}
			if err := s.cleanupStore.Create(r.Context(), &rec); err != nil {
				s.logger.Printf("warn: register cleanup: %v", err)
			}
		}
	}

	q := url.Values{}
	q.Set("decision", "allow")
	q.Set("tool", tool)
	q.Set("target", target)
	q.Set("invocation_id", invocationID)
	q.Set("exit_code", fmt.Sprintf("%d", out.ExitCode))
	q.Set("finding_count", fmt.Sprintf("%d", len(out.Findings)))
	if manifest != nil {
		q.Set("bundle_hash", manifest.BundleHash)
	}
	http.Redirect(w, r, "/ui/engagements/"+id+"?"+q.Encode(),
		http.StatusSeeOther)
}

func formOr(r *http.Request, key, fallback string) string {
	v := r.FormValue(key)
	if v == "" {
		return fallback
	}
	return v
}

func (s *Server) handleUITransitionPost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	to := r.FormValue("to")
	reason := r.FormValue("reason")
	actor := callerFromContext(r.Context())

	_, err := s.store.Transition(r.Context(), engagement.Transition{
		EngagementID: id,
		To:           engagement.State(to),
		Actor:        actor,
		Reason:       reason,
	})
	if err != nil {
		s.logger.Printf("ui transition: %v", err)
		// On failure, redirect back with error in URL fragment (simple v0.1).
		http.Redirect(w, r, "/ui/engagements/"+id+"?error="+err.Error(), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/ui/engagements/"+id, http.StatusSeeOther)
}

// --- helpers ---

// availableTransitions reports the legal target states for a given current
// state, used to render transition buttons.
func availableTransitions(s engagement.State) []string {
	switch s {
	case engagement.StateDraft:
		return []string{"authorized"}
	case engagement.StateAuthorized:
		return []string{"active", "closed"}
	case engagement.StateActive:
		return []string{"paused", "closed"}
	case engagement.StatePaused:
		return []string{"active", "closed"}
	case engagement.StateClosed:
		return []string{"archived"}
	default:
		return nil
	}
}

// uiTemplatePath helps tests locate templates if needed.
func uiTemplatePath() string {
	return filepath.Join("internal", "control", "ui", "templates")
}

// stub: keeps imports useful even if some go unused later
var _ = strings.Contains
