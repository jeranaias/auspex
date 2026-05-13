package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jeranaias/auspex/internal/agent"
	"github.com/jeranaias/auspex/internal/cleanup"
	"github.com/jeranaias/auspex/internal/engagement"
	"github.com/jeranaias/auspex/internal/llm"
	"github.com/jeranaias/auspex/internal/report"
)

// AgentRunRequest is the POST /v1/engagements/{id}/run body.
type AgentRunRequest struct {
	Goal       string `json:"goal"`
	MaxReplans int    `json:"max_replans,omitempty"`

	// SandboxContainer optionally names a docker container that
	// wrappers should exec INTO rather than running on host. Set by
	// bench/inspect/auspex_solver.py for cybench tasks (each sample
	// has its own inspect-cybench-<id>-default-1 container). Empty
	// = host exec (legacy / AD range / synthetic tests).
	SandboxContainer string `json:"sandbox_container,omitempty"`
}

// AgentRunResponse is the final summary returned to a non-SSE
// client (i.e., a JSON-only client without text/event-stream
// Accept). Operators driving via the web UI receive the same
// payload as the terminating "outcome" SSE event.
type AgentRunResponse struct {
	PlanID              string   `json:"plan_id"`
	Executed            int      `json:"executed"`
	Refused             int      `json:"refused"`
	EscalatedToOperator bool     `json:"escalated_to_operator"`
	EscalationReason    string   `json:"escalation_reason,omitempty"`
	NarrativeBytes      int      `json:"narrative_bytes,omitempty"`
	Events              []string `json:"events,omitempty"` // shorthand kinds
}

// handleRunEngagement is POST /v1/engagements/{id}/run. Two
// response shapes:
//
//   - SSE (Accept: text/event-stream) -- streams Runner.Events
//     live; ends with an "outcome" event carrying the final
//     summary.
//   - JSON (default) -- returns the final summary after the
//     run completes.
//
// The endpoint REQUIRES Server.Strategist + Server.LLMClient to
// be configured. When unconfigured, returns 503 so the operator
// knows the agent layer isn't wired into this control plane
// instance.
func (s *Server) handleRunEngagement(w http.ResponseWriter, r *http.Request) {
	if s.llmClient == nil {
		writeError(w, http.StatusServiceUnavailable, "agent_disabled",
			"LLM client not configured on this control plane (set --rigrun-url or --rigrun-stub-file)")
		return
	}

	id := r.PathValue("id")
	var req AgentRunRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.Goal = strings.TrimSpace(req.Goal)
	if req.Goal == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "goal required")
		return
	}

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
		// OK
	default:
		writeError(w, http.StatusConflict, "engagement_not_active",
			fmt.Sprintf("engagement is %s; runner requires active or amendment_pending", eng.State))
		return
	}

	s.gateMu.RLock()
	g, gateLoaded := s.gates[id]
	s.gateMu.RUnlock()
	if !gateLoaded {
		writeError(w, http.StatusServiceUnavailable, "gate_not_loaded",
			"gate cache empty; recreate engagement")
		return
	}

	caller := callerFromContext(r.Context())
	maxReplans := req.MaxReplans
	if maxReplans <= 0 {
		maxReplans = 3
	}

	strategist := &agent.Strategist{
		Client:                    s.llmClient,
		Retriever:                 s.ragRetriever,
		RetrieverLicenseAllowlist: s.ragLicenseAllowlist,
	}
	mercury := &agent.Mercury{Client: s.llmClient}

	eventsCh := make(chan agent.RunEvent, 64)
	runner := &agent.Runner{
		Strategist:          strategist,
		Gate:                g,
		Wrappers:            s.wrapperRegistry,
		AuditRegistry:       s.auditRegistry,
		Events:              eventsCh,
		EngagementID:        eng.ID,
		Caller:              caller,
		AmendmentPending:    eng.State == engagement.StateAmendmentPending,
		AmendmentProposedAt: eng.StateChangedAt,
		MaxReplans:          maxReplans,
		SandboxContainer:    req.SandboxContainer,
	}

	wantsSSE := strings.Contains(r.Header.Get("Accept"), "text/event-stream")
	if wantsSSE {
		s.runEngagementSSE(w, r, runner, eventsCh, mercury, eng, req.Goal)
		return
	}
	s.runEngagementJSON(w, r, runner, eventsCh, mercury, eng, req.Goal)
}

// runEngagementSSE streams events as Server-Sent Events. Each
// event arrives as `event: <kind>\ndata: <json>\n\n`. Stream
// ends after the runner returns and the outcome event flushes.
func (s *Server) runEngagementSSE(w http.ResponseWriter, r *http.Request, runner *agent.Runner, eventsCh chan agent.RunEvent, mercury *agent.Mercury, eng *engagement.Engagement, goal string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	emit := func(e agent.RunEvent) {
		body, _ := json.Marshal(e)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.Kind, body)
		if flusher != nil {
			flusher.Flush()
		}
	}

	streamDone := make(chan struct{})
	go func() {
		for e := range eventsCh {
			emit(e)
		}
		close(streamDone)
	}()

	outcome, err := runner.Run(r.Context(), goal)
	close(eventsCh)
	<-streamDone

	if err != nil {
		emit(agent.RunEvent{
			Kind: "error", Timestamp: time.Now().UTC(),
			Reason: "runner_failed", Detail: err.Error(),
		})
		return
	}

	// Mercury narrative + final summary as the closing event.
	narrativeBytes := 0
	if rep, repErr := s.buildAgentReport(r.Context(), eng); repErr == nil {
		input := mercuryInputFromOutcome(eng.ID, goal, outcome, rep)
		if narrative, mErr := mercury.Compose(r.Context(), input); mErr == nil {
			rep.Narrative = narrative
			narrativeBytes = len(narrative.ExecutiveSummary) + len(narrative.Methodology)
		}
		_ = rep // The full report is rebuildable via auspex-report; the SSE summary just records counts.
	}

	emit(agent.RunEvent{
		Kind: "summary", Timestamp: time.Now().UTC(),
		PlanID: outcome.PlanID,
		Detail: fmt.Sprintf("executed=%d refused=%d escalated=%v narrative_bytes=%d",
			len(outcome.Executed), len(outcome.Refused),
			outcome.EscalatedToOperator, narrativeBytes),
	})
}

// runEngagementJSON runs synchronously and returns a JSON
// envelope at the end. Used by clients that don't want an SSE
// stream (curl/scripts).
func (s *Server) runEngagementJSON(w http.ResponseWriter, r *http.Request, runner *agent.Runner, eventsCh chan agent.RunEvent, mercury *agent.Mercury, eng *engagement.Engagement, goal string) {
	// Drain events into a kind-list (operators reading the JSON
	// envelope still want to know what fired).
	collected := make([]string, 0, 32)
	streamDone := make(chan struct{})
	go func() {
		for e := range eventsCh {
			collected = append(collected, e.Kind)
		}
		close(streamDone)
	}()

	outcome, err := runner.Run(r.Context(), goal)
	close(eventsCh)
	<-streamDone

	if err != nil {
		writeError(w, http.StatusInternalServerError, "runner_failed", err.Error())
		return
	}

	resp := AgentRunResponse{
		PlanID:              outcome.PlanID,
		Executed:            len(outcome.Executed),
		Refused:             len(outcome.Refused),
		EscalatedToOperator: outcome.EscalatedToOperator,
		EscalationReason:    outcome.EscalationReason,
		Events:              collected,
	}

	// Mercury narrative best-effort; the JSON envelope just
	// reports the byte count so the client can decide whether
	// to fetch the full report.
	if rep, repErr := s.buildAgentReport(r.Context(), eng); repErr == nil {
		input := mercuryInputFromOutcome(eng.ID, goal, outcome, rep)
		if narrative, mErr := mercury.Compose(r.Context(), input); mErr == nil {
			resp.NarrativeBytes = len(narrative.ExecutiveSummary) + len(narrative.Methodology)
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// buildAgentReport assembles the engagement-data report Mercury
// needs as input.
func (s *Server) buildAgentReport(ctx context.Context, eng *engagement.Engagement) (*report.Report, error) {
	return report.Build(ctx, eng.ID, report.BuildOptions{
		Store:         s.store,
		AuditRegistry: s.auditRegistry,
		EvidenceRoot:  s.evidenceRoot,
		EvidenceKeys:  s.evidenceKeys,
		GeneratedBy:   "auspex-control/agent",
	})
}

// mercuryInputFromOutcome packs the runner's Outcome + the
// engagement's recent state into Mercury's input shape.
func mercuryInputFromOutcome(engagementID, goal string, outcome *agent.Outcome, rep *report.Report) agent.MercuryInput {
	return agent.MercuryInput{
		EngagementID:  engagementID,
		Goal:          goal,
		Outcome:       outcome,
		Findings:      rep.Findings,
		GateActivity:  rep.GateActivity,
		StateTimeline: rep.StateTimeline,
		Invocations:   rep.Invocations,
	}
}

// --- UI handler: GET /ui/engagements/{id}/run ---

// handleUIRunPage renders the agent-run page. The page contains a
// goal input + a streaming event log fed by EventSource against
// /v1/engagements/{id}/run.
func (s *Server) handleUIRunPage(w http.ResponseWriter, r *http.Request) {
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
		Title:      "Agent run -- " + id,
		Operator:   callerFromContext(r.Context()),
		Engagement: &resp,
	}
	s.renderTemplate(w, "agent_run.html", td)
}

// --- helper: silence unused-import warnings when callers are absent ---
var (
	_ = cleanup.ImplantNoCallbackPredicate
	_ = llm.Request{}
)
