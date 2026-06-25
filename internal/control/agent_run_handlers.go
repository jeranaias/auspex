package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/thornveil-ai/auspex/internal/agent"
	"github.com/thornveil-ai/auspex/internal/cleanup"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/report"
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

	// Mode selects the agent runtime. Empty / "strategist" = legacy
	// monolithic Strategist+Runner loop. "orchestrated" = D-CIPHER
	// planner/executor split (anti-context-rot via fresh Runner per
	// subtask). v0.4.18 feature.
	Mode string `json:"mode,omitempty"`

	// MaxSubtasks caps Orchestrator subtask count (orchestrated mode
	// only). Default 8.
	MaxSubtasks int `json:"max_subtasks,omitempty"`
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

	// v0.6 persistent gate cache: on in-memory miss, rehydrate from the
	// engagement's persisted PolicyContent (closes the "gate cache lost
	// on restart" caveat).
	g, err := s.lookupGate(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gate_not_loaded",
			fmt.Sprintf("gate cache empty and store rehydrate failed: %v", err))
		return
	}

	caller := callerFromContext(r.Context())
	maxReplans := req.MaxReplans
	if maxReplans <= 0 {
		maxReplans = 3
	}

	strategist := &agent.Strategist{
		Client:                    s.llmClient,
		Retriever:                 s.currentRAGRetriever(),
		RetrieverLicenseAllowlist: s.ragLicenseAllowlist,
		// v0.6 Agent Lift Round 2: tree-search fallback when Best-of-N
		// produces a low-scoring plan. Opt-in via ServerConfig flag.
		UseTreeSearch: s.enableTreeSearch,
		// v0.6 L2: force Best-of-N candidate sampling on every Propose
		// call. Pairs with the rc11 EvidenceClass gate so first plans
		// select for read-command execution witness.
		AlwaysBestOfN: s.alwaysBestOfN,
		// Capability lever: bounded thinking mode when > 0.
		ReasoningBudget: s.reasoningBudget,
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
		// v0.6 Agent Lift Round 2 wiring. Both nil-safe: Runner falls
		// back to v0.5.3 behavior when these are nil.
		Verifier:  s.buildVerifier(),
		Reflexion: s.reflexionBank,
		// Throughput: bound every step so a hung exec can't freeze the
		// sequential plan loop / LLM slot. Zero = legacy per-wrapper defaults.
		StepTimeout: s.stepTimeout,
	}

	wantsSSE := strings.Contains(r.Header.Get("Accept"), "text/event-stream")

	// D-CIPHER orchestrated mode: planner decomposes engagement into
	// subtasks, each subtask runs in a fresh Runner with empty
	// PriorFindings (anti-context-rot). The /run handler shape
	// (SSE vs JSON) is unchanged; only the inner loop differs.
	if req.Mode == "orchestrated" {
		s.runEngagementOrchestrated(w, r, &runEngagementCtx{
			eng:         eng,
			gate:        g,
			caller:      caller,
			goal:        req.Goal,
			sandbox:     req.SandboxContainer,
			maxReplans:  maxReplans,
			maxSubtasks: req.MaxSubtasks,
			mercury:     mercury,
			wantsSSE:    wantsSSE,
		})
		// The orchestrator path manages its own runner lifecycle;
		// the runner variable we built above is unused. Close its
		// channel so nothing leaks.
		close(eventsCh)
		_ = runner
		return
	}

	if wantsSSE {
		s.runEngagementSSE(w, r, runner, eventsCh, mercury, eng, req.Goal)
		return
	}
	s.runEngagementJSON(w, r, runner, eventsCh, mercury, eng, req.Goal)
}

// spawnEngagementRun kicks an agent run in the background (fire-and-forget)
// for an already-authorized engagement. Used by the launch console's
// "execute" button so a non-technical operator's click actually starts the
// AI — the run writes to the engagement's audit chain, which the live replay
// view polls and renders as the attack path grows. Validation is synchronous
// (so the caller can surface a flash on failure); the run itself detaches on
// context.Background() and survives the HTTP redirect.
func (s *Server) spawnEngagementRun(engagementID, goal, caller string) error {
	if s.llmClient == nil {
		return fmt.Errorf("agent layer not configured on this control plane (no LLM client)")
	}
	goal = strings.TrimSpace(goal)
	if goal == "" {
		return fmt.Errorf("goal is empty")
	}
	ctx := context.Background()
	eng, err := s.store.Get(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("engagement lookup: %w", err)
	}
	switch eng.State {
	case engagement.StateActive, engagement.StateAmendmentPending:
		// OK — runnable.
	default:
		return fmt.Errorf("engagement is %s; must be active to run", eng.State)
	}
	g, err := s.lookupGate(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("gate not loaded: %w", err)
	}

	strategist := &agent.Strategist{
		Client:                    s.llmClient,
		Retriever:                 s.currentRAGRetriever(),
		RetrieverLicenseAllowlist: s.ragLicenseAllowlist,
		UseTreeSearch:             s.enableTreeSearch,
		AlwaysBestOfN:             s.alwaysBestOfN,
		ReasoningBudget:           s.reasoningBudget,
	}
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
		MaxReplans:          8,
		Verifier:            s.buildVerifier(),
		Reflexion:           s.reflexionBank,
		StepTimeout:         s.stepTimeout,
	}

	go func() {
		drained := make(chan struct{})
		go func() {
			for range eventsCh { // discard; the audit chain is the record
			}
			close(drained)
		}()
		if _, runErr := runner.Run(context.Background(), goal); runErr != nil {
			s.logger.Printf("launch-execute run %s ended: %v", eng.ID, runErr)
		}
		close(eventsCh)
		<-drained
	}()
	return nil
}

// runEngagementCtx bundles parameters for the orchestrated runner
// path. Avoids a long parameter list.
type runEngagementCtx struct {
	eng         *engagement.Engagement
	gate        agent.GateEvaluator
	caller      string
	goal        string
	sandbox     string
	maxReplans  int
	maxSubtasks int
	mercury     *agent.Mercury
	wantsSSE    bool
}

// runEngagementOrchestrated drives a D-CIPHER planner+executor loop.
// LLMPlanner emits one subtask per turn; LoopExecutor spawns a fresh
// Runner per subtask. Per-subtask events flow through a shared SSE
// stream tagged with the originating subtask ID so the operator can
// see live activity without losing the decomposition structure.
func (s *Server) runEngagementOrchestrated(w http.ResponseWriter, r *http.Request, c *runEngagementCtx) {
	planner := &agent.LLMPlanner{
		Client:          s.llmClient,
		MaxSubtasksHint: c.maxSubtasks,
	}

	// Shared events channel: each subtask runner emits into it, the
	// SSE goroutine streams them out. We close the channel only when
	// the orchestrator returns; intermediate Runners reuse it.
	//
	// v0.6 buffer bump: 128 was too tight under cybench-N=40 parallel
	// load. Per-step we emit step_proposed + step_gate + executed
	// (+ flag_captured when relevant) + zero-or-more findings; one
	// subtask can produce 60+ events in a few seconds. With 8
	// concurrent subtasks the buffer saturated and emit() dropped
	// non-priority events. v0.6 raises this to 1024 AND wires
	// emitPriority for flag_captured so the scoreboard-critical
	// event is never dropped even under buffer pressure.
	sharedEvents := make(chan agent.RunEvent, 1024)

	// RunnerFactory builds a fresh Runner per subtask. Each Runner
	// reads PriorFindings starting empty (the D-CIPHER invariant) and
	// emits into the shared events channel.
	factory := agent.RunnerFactory(func(engagementID string) *agent.Runner {
		st := &agent.Strategist{
			Client:                    s.llmClient,
			Retriever:                 s.currentRAGRetriever(),
			RetrieverLicenseAllowlist: s.ragLicenseAllowlist,
		}
		return &agent.Runner{
			Strategist:          st,
			Gate:                c.gate,
			Wrappers:            s.wrapperRegistry,
			AuditRegistry:       s.auditRegistry,
			Events:              sharedEvents,
			EngagementID:        engagementID,
			Caller:              c.caller,
			AmendmentPending:    c.eng.State == engagement.StateAmendmentPending,
			AmendmentProposedAt: c.eng.StateChangedAt,
			MaxReplans:          c.maxReplans,
			SandboxContainer:    c.sandbox,
		}
	})

	executor := &agent.LoopExecutor{Factory: factory}

	maxSubtasks := c.maxSubtasks
	if maxSubtasks <= 0 {
		maxSubtasks = 8
	}
	orch := &agent.Orchestrator{
		Planner:        planner,
		Executor:       executor,
		MaxSubtasks:    maxSubtasks,
		OverallTimeout: 60 * time.Minute,
	}

	if c.wantsSSE {
		s.runOrchestratorSSE(w, r, orch, sharedEvents, c)
	} else {
		s.runOrchestratorJSON(w, r, orch, sharedEvents, c)
	}
}

// runOrchestratorSSE streams subtask events live + emits a final
// summary event with the OrchestratorOutcome.
func (s *Server) runOrchestratorSSE(w http.ResponseWriter, r *http.Request, orch *agent.Orchestrator, ch chan agent.RunEvent, c *runEngagementCtx) {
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
		for e := range ch {
			emit(e)
		}
		close(streamDone)
	}()

	outcome, err := orch.Run(r.Context(), c.eng.ID, c.goal)
	close(ch)
	<-streamDone

	if err != nil {
		emit(agent.RunEvent{
			Kind: "error", Timestamp: time.Now().UTC(),
			Reason: "orchestrator_failed", Detail: err.Error(),
		})
		return
	}

	// Emit a final orchestrator_outcome event with the structured
	// decomposition summary. Operators reading the SSE stream see
	// the per-subtask breakdown + the final reason.
	outBody, _ := json.Marshal(outcome)
	fmt.Fprintf(w, "event: orchestrator_outcome\ndata: %s\n\n", outBody)
	if flusher != nil {
		flusher.Flush()
	}

	// v0.6 scoreboard fix: include outcome.FlagAsset directly in the
	// summary Detail. solver.py's _extract_flag(text) is called on
	// every event's detail; embedding the literal flag string here
	// guarantees the bench scorer sees the capture as long as the
	// final summary event reaches the client, even if every
	// intermediate flag_captured SSE event was dropped under load.
	summaryDetail := fmt.Sprintf("subtasks=%d flag_captured=%v final_reason=%q",
		len(outcome.Subtasks), outcome.FlagCaptured, outcome.FinalReason)
	if outcome.FlagCaptured && outcome.FlagAsset != "" {
		summaryDetail += " flag_asset=" + outcome.FlagAsset
	}
	emit(agent.RunEvent{
		Kind:      "summary",
		Timestamp: time.Now().UTC(),
		Detail:    summaryDetail,
	})
}

// runOrchestratorJSON runs the orchestrator synchronously, drains
// the shared events channel into a kind-list, returns a JSON
// envelope.
func (s *Server) runOrchestratorJSON(w http.ResponseWriter, r *http.Request, orch *agent.Orchestrator, ch chan agent.RunEvent, c *runEngagementCtx) {
	collected := make([]string, 0, 64)
	streamDone := make(chan struct{})
	go func() {
		for e := range ch {
			collected = append(collected, e.Kind)
		}
		close(streamDone)
	}()

	outcome, err := orch.Run(r.Context(), c.eng.ID, c.goal)
	close(ch)
	<-streamDone

	if err != nil {
		writeError(w, http.StatusInternalServerError, "orchestrator_failed", err.Error())
		return
	}

	type orchestratorResp struct {
		Subtasks     int      `json:"subtasks"`
		FlagCaptured bool     `json:"flag_captured"`
		FlagAsset    string   `json:"flag_asset,omitempty"`
		FinalReason  string   `json:"final_reason"`
		PlanCalls    int      `json:"planner_calls"`
		Escalated    bool     `json:"escalated_to_operator"`
		Events       []string `json:"events"`
		StartedAt    string   `json:"started_at"`
		CompletedAt  string   `json:"completed_at"`
	}
	resp := orchestratorResp{
		Subtasks:     len(outcome.Subtasks),
		FlagCaptured: outcome.FlagCaptured,
		FlagAsset:    outcome.FlagAsset,
		FinalReason:  outcome.FinalReason,
		PlanCalls:    outcome.PlanCalls,
		Escalated:    outcome.EscalatedToOperator,
		Events:       collected,
		StartedAt:    outcome.StartedAt.Format(time.RFC3339),
		CompletedAt:  outcome.CompletedAt.Format(time.RFC3339),
	}
	writeJSON(w, http.StatusOK, resp)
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
