package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/cleanup"
	"github.com/thornveil-ai/auspex/internal/commitment"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/gate"
	"github.com/thornveil-ai/auspex/internal/policy"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// --- /healthz, /v1/version ---

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
}

// handleDetailedHealth serves GET /v1/health -- the operator-facing
// observability surface. Counts only, no engagement-specific detail,
// so it's safe to poll from external monitoring without leaking RoE.
//
// Public (no auth) by design: external prometheus / kubelet probes
// scrape this without operator tokens. If exposing the surface beyond
// the cluster, terminate auth at the ingress.
func (s *Server) handleDetailedHealth(w http.ResponseWriter, r *http.Request) {
	resp := DetailedHealthResponse{
		Status:  "ok",
		Version: Version,
		Uptime:  time.Since(s.startedAt).Round(time.Second).String(),
	}

	// Engagements: total + state histogram. Use List which is bounded
	// by store size; production may swap to a count-by-state query.
	if engs, err := s.store.List(r.Context()); err == nil {
		resp.Engagements.Total = len(engs)
		byState := map[string]int{}
		for _, e := range engs {
			byState[string(e.State)]++
		}
		if len(byState) > 0 {
			resp.Engagements.ByState = byState
		}
	}

	// Gates: in-memory cache occupancy + persistent backstop status.
	s.gateMu.RLock()
	resp.Gates.Cached = len(s.gates)
	s.gateMu.RUnlock()
	// Persistent cache is on whenever the engagement store is wired
	// (which is always for a valid Server). Surfaced as a positive
	// signal for federal AOs who want to verify the v0.6 substrate.
	resp.Gates.PersistentEnabled = s.store != nil

	// Audit: TSA + anchor loop. Both pulled from Server fields so the
	// health snapshot reflects current wiring without restart.
	resp.Audit.TSAConfigured = s.tsa != nil
	if s.tsa != nil {
		resp.Audit.AnchorLoopRunning = s.tsaAnchorInterval > 0
		resp.Audit.TSAIssuer = s.tsa.Issuer()
	}

	// Wrappers: count only. LOW-1 mitigation (pentest 2026-05-23,
	// Vexera): the sorted-names list previously emitted here disclosed
	// which T3/T4 wrappers were loaded (evil_winrm, sliver, impacket,
	// etc.) to any unauthenticated caller. That's a recon shortcut for
	// an attacker: knowing impacket+evil_winrm are loaded tells them
	// AD-takeover capability is present without probing. The count
	// stays public for liveness signal; the names are now behind auth.
	if s.wrapperRegistry != nil {
		names := s.wrapperRegistry.Names()
		resp.Wrappers.Count = len(names)
		// names list intentionally NOT populated in the unauth response.
		// Authenticated operators retrieve the inventory via a separate
		// authenticated endpoint (or by reading the source / running
		// /v1/wrappers if/when added).
	}

	// Adapters: nil for both -- Caldera/AGT live in internal/interop
	// but aren't wired into Server yet. When they land (v0.7), populate
	// here from Server.caldera/Server.agt fields.
	resp.Adapters.Caldera = nil
	resp.Adapters.AGT = nil

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, VersionResponse{
		Version:   Version,
		GoVersion: runtime.Version(),
	})
}

// --- POST /v1/engagements ---

func (s *Server) handleCreateEngagement(w http.ResponseWriter, r *http.Request) {
	var req CreateEngagementRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	// Resolve policy content. HIGH-1 mitigation (pentest 2026-05-23,
	// Vexera): the `policy_path` branch is REMOVED. The prior version
	// called os.ReadFile(req.PolicyPath) with no path validation,
	// allowing any authenticated operator to read arbitrary host
	// files (including /etc/shadow, audit-chain HMAC keys, etc.).
	// Operators MUST submit policy bytes inline via policy_content;
	// this is the canonical and signed path. If file-path upload is
	// required, the long-term fix is a content-addressed store
	// (operator uploads bytes, server returns sha256 reference) --
	// tracked separately.
	var policyBytes []byte
	if req.PolicyContent == "" {
		writeError(w, http.StatusBadRequest, "bad_request",
			"policy_content required (policy_path support removed -- HIGH-1)")
		return
	}
	policyBytes = []byte(req.PolicyContent)

	// Parse + verify signature. HIGH-1: the previous code surfaced
	// yaml.Unmarshal errors verbatim, which can leak file content
	// fragments when policy_content is malformed. We keep the
	// behavior unchanged for inline content (operator submitted it,
	// no information disclosure beyond their own input) but flag
	// the issue here for follow-up sanitisation.
	var sp policy.SignetPolicy
	if err := yaml.Unmarshal(policyBytes, &sp); err != nil {
		writeError(w, http.StatusBadRequest, "bad_policy",
			fmt.Sprintf("parse policy: %v", err))
		return
	}
	// Normalize empty configs (typed-nil-interface trap)
	for i, c := range sp.Pipeline {
		if m, ok := c.Config.(map[string]any); ok && len(m) == 0 {
			sp.Pipeline[i].Config = nil
		}
	}
	if err := policy.Verify(&sp, s.operatorPub); err != nil {
		writeError(w, http.StatusBadRequest, "signature_invalid",
			fmt.Sprintf("policy signature verify: %v", err))
		return
	}

	// Compute hash
	hash, err := policy.CanonicalSignetHash(&sp)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}

	// Persist engagement. PolicyContent is stored so a restarted control
	// plane can lazy-load the gate from store (closes the v0.5.x "gate
	// cache lost on restart" caveat -- see gateForEngagement).
	eng := engagement.Engagement{
		ID:              sp.EngagementID,
		State:           engagement.StateDraft,
		PolicyHash:      hash,
		PolicySignature: sp.Signature,
		PolicySignedBy:  sp.SignedBy,
		PolicyVersion:   1,
		PolicyContent:   string(policyBytes),
	}
	if s.evidenceKeys != nil {
		ref, err := s.evidenceKeys.Generate(eng.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "evidence_key_generate",
				fmt.Sprintf("evidence key: %v", err))
			return
		}
		eng.EvidenceKeyRef = ref
	}
	if err := s.store.Create(r.Context(), eng); err != nil {
		if errors.Is(err, engagement.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "already_exists",
				fmt.Sprintf("engagement %s already exists", sp.EngagementID))
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}

	// Pre-cache the gate (so first evaluate is fast)
	if _, err := s.gateFor(sp.EngagementID, string(policyBytes)); err != nil {
		// Engagement persisted; gate load is a soft failure (next evaluate retries).
		s.logger.Printf("warn: pre-cache gate for %s: %v", sp.EngagementID, err)
	}

	got, err := s.store.Get(r.Context(), sp.EngagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, engagementToResponse(got))
}

// --- GET /v1/engagements ---

func (s *Server) handleListEngagements(w http.ResponseWriter, r *http.Request) {
	engs, err := s.store.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	out := EngagementListResponse{
		Engagements: make([]EngagementResponse, len(engs)),
	}
	for i, e := range engs {
		out.Engagements[i] = engagementToResponse(&e)
	}
	writeJSON(w, http.StatusOK, out)
}

// --- GET /v1/engagements/{id} ---

func (s *Server) handleGetEngagement(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	eng, err := s.store.Get(r.Context(), id)
	if errors.Is(err, engagement.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found",
			fmt.Sprintf("engagement %s not found", id))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, engagementToResponse(eng))
}

// --- POST /v1/engagements/{id}/transition ---

func (s *Server) handleTransitionEngagement(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req TransitionRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	actor := req.Actor
	if actor == "" {
		actor = callerFromContext(r.Context())
	}
	if actor == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "actor required")
		return
	}

	eng, err := s.store.Transition(r.Context(), engagement.Transition{
		EngagementID: id,
		To:           engagement.State(req.To),
		Actor:        actor,
		Reason:       req.Reason,
	})
	if err != nil {
		switch {
		case errors.Is(err, engagement.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found",
				fmt.Sprintf("engagement %s not found", id))
		case errors.Is(err, engagement.ErrInvalidTransition):
			writeError(w, http.StatusConflict, "invalid_transition", err.Error())
		case errors.Is(err, engagement.ErrPreconditionFail):
			writeError(w, http.StatusBadRequest, "precondition_fail", err.Error())
		case errors.Is(err, engagement.ErrTerminalState):
			writeError(w, http.StatusConflict, "terminal_state", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, engagementToResponse(eng))
}

// --- POST /v1/engagements/{id}/evaluate ---

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req EvaluateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	// Look up engagement to confirm it exists and is in active state.
	eng, err := s.store.Get(r.Context(), id)
	if errors.Is(err, engagement.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found",
			fmt.Sprintf("engagement %s not found", id))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}

	// Engagements in active or amendment_pending accept evaluations;
	// amendment_pending lets AmendmentInFlightCheck decide per-request
	// (refusing new work but grandfathering pre-proposal requests).
	switch eng.State {
	case engagement.StateActive, engagement.StateAmendmentPending:
		// OK
	default:
		writeError(w, http.StatusConflict, "engagement_not_active",
			fmt.Sprintf("engagement is %s; only active or amendment_pending engagements accept evaluations", eng.State))
		return
	}

	// Lookup the gate. v0.6 persistent cache: on in-memory miss,
	// rehydrate from the engagement's persisted PolicyContent.
	g, err := s.lookupGate(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gate_not_loaded",
			fmt.Sprintf("gate cache empty and store rehydrate failed: %v", err))
		return
	}

	// Decode commitments (each is a YAML-serialized receipt)
	commitments := make([]*commitment.Receipt, 0, len(req.Commitments))
	for i, c := range req.Commitments {
		rec, err := commitment.ParseReceipt([]byte(c))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_commitment",
				fmt.Sprintf("commitment[%d]: %v", i, err))
			return
		}
		commitments = append(commitments, rec)
	}

	at := req.At
	if at.IsZero() {
		at = time.Now().UTC()
	}

	gateReq := gate.Request{
		Target:              req.Target,
		Tool:                req.Tool,
		Caller:              callerFromContext(r.Context()),
		Action:              req.Action,
		Category:            gate.Category(req.Category),
		RiskTier:            gate.RiskTier(req.RiskTier),
		Classification:      req.Classification,
		CallerClearance:     req.CallerClearance,
		Commitments:         commitments,
		ApproverKeys:        s.approverKeys,
		At:                  at,
		AmendmentPending:    eng.State == engagement.StateAmendmentPending,
		AmendmentProposedAt: eng.StateChangedAt,
	}

	result := g.Evaluate(gateReq)

	writeJSON(w, http.StatusOK, EvaluateResponse{
		Decision:    string(result.Decision),
		Reason:      result.Reason,
		Check:       result.Check,
		Detail:      result.Detail,
		EvaluatedAt: result.EvaluatedAt,
	})
}

// --- POST /v1/engagements/{id}/invoke ---

func (s *Server) handleInvoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	if s.wrapperRegistry == nil {
		writeError(w, http.StatusServiceUnavailable, "wrappers_disabled",
			"wrapper registry not configured on this server")
		return
	}

	var req InvokeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Tool == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "tool required")
		return
	}

	// Look up engagement; require active state.
	eng, err := s.store.Get(r.Context(), id)
	if errors.Is(err, engagement.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found",
			fmt.Sprintf("engagement %s not found", id))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	switch eng.State {
	case engagement.StateActive, engagement.StateAmendmentPending:
		// OK — AmendmentInFlightCheck inside the gate decides whether
		// to refuse the invocation based on timing (pre-proposal
		// requests are grandfathered through).
	default:
		writeError(w, http.StatusConflict, "engagement_not_active",
			fmt.Sprintf("engagement is %s; only active or amendment_pending engagements accept invocations", eng.State))
		return
	}

	// Look up gate (v0.6 persistent cache: store-rehydrate on miss).
	g, err := s.lookupGate(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gate_not_loaded",
			fmt.Sprintf("gate cache empty and store rehydrate failed: %v", err))
		return
	}

	// Look up wrapper
	wp, ok := s.wrapperRegistry.Get(req.Tool)
	if !ok {
		writeError(w, http.StatusBadRequest, "wrapper_not_registered",
			fmt.Sprintf("wrapper %q not registered", req.Tool))
		return
	}

	// Decode commitments
	commitments := make([]*commitment.Receipt, 0, len(req.Commitments))
	for i, c := range req.Commitments {
		rec, err := commitment.ParseReceipt([]byte(c))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_commitment",
				fmt.Sprintf("commitment[%d]: %v", i, err))
			return
		}
		commitments = append(commitments, rec)
	}

	at := req.At
	if at.IsZero() {
		at = time.Now().UTC()
	}

	// Default category/risk-tier from wrapper if not provided
	cat := req.Category
	if cat == "" {
		cat = wp.Category()
	}
	rt := req.RiskTier
	if rt == "" {
		rt = wp.RiskTier()
	}

	caller := callerFromContext(r.Context())
	gateReq := gate.Request{
		Target:              req.Target,
		Tool:                req.Tool,
		Caller:              caller,
		Action:              req.Action,
		Category:            gate.Category(cat),
		RiskTier:            gate.RiskTier(rt),
		Classification:      req.Classification,
		CallerClearance:     req.CallerClearance,
		BurnClass:           wp.BurnClass(),
		Commitments:         commitments,
		ApproverKeys:        s.approverKeys,
		At:                  at,
		AmendmentPending:    eng.State == engagement.StateAmendmentPending,
		AmendmentProposedAt: eng.StateChangedAt,
	}

	// Gate evaluation
	result := g.Evaluate(gateReq)
	resp := InvokeResponse{
		Decision: string(result.Decision),
		Reason:   result.Reason,
		Check:    result.Check,
		Detail:   result.Detail,
	}

	// Audit the gate decision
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
			"target":   req.Target,
			"tool":     req.Tool,
			"category": cat,
			"caller":   caller,
			"reason":   result.Reason,
		},
	}); err != nil {
		s.logger.Printf("warn: audit gate decision: %v", err)
	}

	// On non-allow, return without executing
	if result.Decision != gate.DecisionAllow {
		writeJSON(w, http.StatusOK, resp)
		return
	}

	// Execute the wrapper
	invocationID, err := newInvocationID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	evidenceRoot := s.evidenceRoot
	if evidenceRoot == "" {
		evidenceRoot = "evidence"
	}
	evidenceDir := filepath.Join(evidenceRoot, id, invocationID)

	encKey, err := s.resolveEvidenceKey(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "evidence_key_resolve",
			fmt.Sprintf("evidence key: %v", err))
		return
	}

	inv := wrapper.Invocation{
		EngagementID:  id,
		InvocationID:  invocationID,
		Target:        req.Target,
		Params:        req.Params,
		Operator:      caller,
		EvidenceDir:   evidenceDir,
		Timeout:       60 * time.Second,
		EncryptionKey: encKey,
	}

	ctx, cancel := context.WithTimeout(r.Context(), inv.Timeout)
	defer cancel()

	wrapperOutput, err := wp.Execute(ctx, inv)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "execute_failed", err.Error())
		return
	}

	manifest, err := wrapper.WriteEvidence(evidenceDir, inv, wrapperOutput, req.Tool)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "evidence_failed", err.Error())
		return
	}

	resp.Execution = &InvokeExecution{
		InvocationID: invocationID,
		ExitCode:     wrapperOutput.ExitCode,
		DurationMS:   wrapperOutput.Duration.Milliseconds(),
		FindingCount: len(wrapperOutput.Findings),
		BundleHash:   manifest.BundleHash,
		EvidenceDir:  evidenceDir,
		StartedAt:    wrapperOutput.StartedAt,
		CompletedAt:  wrapperOutput.CompletedAt,
		SideEffects:  wrapperOutput.SideEffects,
	}

	// Auto-register produced artifacts in the cleanup store.
	if s.cleanupStore != nil && len(wrapperOutput.ProducedArtifacts) > 0 {
		for _, pa := range wrapperOutput.ProducedArtifacts {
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
				s.logger.Printf("warn: register cleanup for %s: %v", pa.Kind, err)
			}
		}
	}

	// Audit the invocation
	if err := s.appendAudit(id, audit.Entry{
		Kind:    audit.KindToolInvocation,
		Stage:   audit.StageRecord,
		Outcome: audit.OutcomeRecord,
		Detail: map[string]any{
			"tool":          req.Tool,
			"target":        req.Target,
			"invocation_id": invocationID,
			"exit_code":     wrapperOutput.ExitCode,
			"finding_count": len(wrapperOutput.Findings),
			"bundle_hash":   manifest.BundleHash,
			"evidence_dir":  evidenceDir,
		},
	}); err != nil {
		s.logger.Printf("warn: audit invocation: %v", err)
	}

	writeJSON(w, http.StatusOK, resp)
}

// triggersFromStrings converts ProducedArtifact.RequiredFor strings to
// cleanup.Trigger values. Empty input falls back to engagement_close
// (handled by cleanup.Record.IsRequiredAt).
func triggersFromStrings(s []string) []cleanup.Trigger {
	if len(s) == 0 {
		return nil
	}
	out := make([]cleanup.Trigger, 0, len(s))
	for _, t := range s {
		out = append(out, cleanup.Trigger(t))
	}
	return out
}

// newInvocationID generates a sortable, unique invocation identifier.
func newInvocationID() (string, error) {
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		return "", err
	}
	return fmt.Sprintf("inv-%s-%s",
		time.Now().UTC().Format("20060102-150405"),
		hex.EncodeToString(rnd)), nil
}

// --- helpers ---

func engagementToResponse(e *engagement.Engagement) EngagementResponse {
	return EngagementResponse{
		ID:              e.ID,
		State:           string(e.State),
		PolicyHash:      e.PolicyHash,
		PolicySignature: e.PolicySignature,
		PolicySignedBy:  e.PolicySignedBy,
		PolicyVersion:   e.PolicyVersion,
		CreatedAt:       e.CreatedAt,
		StateChangedAt:  e.StateChangedAt,
		EvidenceKeyRef:  e.EvidenceKeyRef,
	}
}

// loadGateFromPolicy parses + verifies a signed policy YAML and returns
// a Gate. Used by Server.gateFor when a fresh engagement is created.
//
// When the server has an amendment store wired, it's passed as the
// AmendmentResolver so the gate's AmendmentAuthorityCheck upgrades
// from structural to cryptographic verification of receipts.
func (s *Server) loadGateFromPolicy(policyContent string, pub ed25519.PublicKey) (*gate.Gate, error) {
	// Write to a temp file because gate.Open takes a path. v0.2 will
	// add a gate.OpenBytes alternative for in-memory loading.
	f, err := os.CreateTemp("", "auspex-policy-*.yaml")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name()) //nolint:errcheck
	if _, err := f.WriteString(policyContent); err != nil {
		f.Close() //nolint:errcheck
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	var resolver gate.AmendmentResolver
	if s != nil && s.amendments != nil {
		resolver = s.amendments
	}
	return gate.OpenWithResolver(f.Name(), pub, resolver)
}
