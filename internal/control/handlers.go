package control

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeranaias/auspex/internal/commitment"
	"github.com/jeranaias/auspex/internal/engagement"
	"github.com/jeranaias/auspex/internal/gate"
	"github.com/jeranaias/auspex/internal/policy"
)

// --- /healthz, /v1/version ---

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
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

	// Resolve policy content
	var policyBytes []byte
	switch {
	case req.PolicyContent != "":
		policyBytes = []byte(req.PolicyContent)
	case req.PolicyPath != "":
		var err error
		policyBytes, err = os.ReadFile(req.PolicyPath) //nolint:gosec
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request",
				fmt.Sprintf("read policy_path: %v", err))
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "bad_request",
			"either policy_content or policy_path required")
		return
	}

	// Parse + verify signature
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

	// Persist engagement
	eng := engagement.Engagement{
		ID:              sp.EngagementID,
		State:           engagement.StateDraft,
		PolicyHash:      hash,
		PolicySignature: sp.Signature,
		PolicySignedBy:  sp.SignedBy,
		PolicyVersion:   1,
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

	// Reject evaluation against non-active engagements.
	switch eng.State {
	case engagement.StateActive:
		// OK
	default:
		writeError(w, http.StatusConflict, "engagement_not_active",
			fmt.Sprintf("engagement is %s; only active engagements accept evaluations", eng.State))
		return
	}

	// Lookup the gate. v0.1: gate is pre-cached at create time. If the
	// server restarted, the cache is empty and we need the policy
	// content again; v0.1 returns 503 in that case (caller can recreate).
	s.gateMu.RLock()
	g, gateLoaded := s.gates[id]
	s.gateMu.RUnlock()
	if !gateLoaded {
		writeError(w, http.StatusServiceUnavailable, "gate_not_loaded",
			"gate cache empty; recreate engagement or restart with persistent gate cache (v0.2)")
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
		Target:          req.Target,
		Tool:            req.Tool,
		Caller:          callerFromContext(r.Context()),
		Action:          req.Action,
		Category:        gate.Category(req.Category),
		RiskTier:        gate.RiskTier(req.RiskTier),
		Classification:  req.Classification,
		CallerClearance: req.CallerClearance,
		Commitments:     commitments,
		ApproverKeys:    s.approverKeys,
		At:              at,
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
	}
}

// loadGateFromPolicy parses + verifies a signed policy YAML and returns
// a Gate. Used by Server.gateFor when a fresh engagement is created.
func loadGateFromPolicy(policyContent string, pub ed25519.PublicKey) (*gate.Gate, error) {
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
	return gate.Open(f.Name(), pub)
}
