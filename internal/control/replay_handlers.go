package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"

	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/report"
)

// ReplayStep is one row of the kill-chain replay timeline.
type ReplayStep struct {
	N         int      `json:"n"`                   // 1-based step number
	Tool      string   `json:"tool"`                // wrapper invoked
	Target    string   `json:"target"`              // asset acted on
	Command   string   `json:"command,omitempty"`   // actual command line run
	Rationale string   `json:"rationale,omitempty"` // the model's stated "why" for this step
	Action    string   `json:"action,omitempty"`    // the model's intent for this step
	ExitCode  int      `json:"exit_code"`           // wrapper exit code
	Findings  []string `json:"findings,omitempty"`  // titles of findings produced
	Captured  string   `json:"captured,omitempty"`  // non-empty if this step captured the flag
	Timestamp string   `json:"timestamp"`           // formatted start time
	DurationS string   `json:"duration,omitempty"`  // human duration
	ColorIdx  int      `json:"color_idx"`           // tool -> stable palette index, for the visual ribbon
}

// ReplayToolLegend maps a tool name to its ribbon color index.
type ReplayToolLegend struct {
	Name     string `json:"name"`
	ColorIdx int    `json:"color_idx"`
}

// ReplaySummary is the at-a-glance shape of the engagement: a few numbers
// that let a viewer grasp the run without reading every step.
type ReplaySummary struct {
	StepCount   int    `json:"steps"`
	ToolCount   int    `json:"tools"`
	TargetCount int    `json:"targets"`
	Duration    string `json:"duration,omitempty"`
	Captured    bool   `json:"captured"`
}

// ReplayView is the page/API payload: the ordered steps + the engagement
// summary needed to frame them.
type ReplayView struct {
	EngagementID string       `json:"engagement_id"`
	DisplayTitle string       `json:"display_title,omitempty"` // plain task name
	DisplaySub   string       `json:"display_subtitle,omitempty"`
	State        string       `json:"state"`
	Live         bool         `json:"-"` // UI: auto-refresh to watch the chain grow
	Steps        []ReplayStep `json:"steps"`
	Flag         string       `json:"flag,omitempty"` // the captured flag, if any
	ChainStatus  string       `json:"chain_status"`   // verified / unverified / fail / error
	ChainEntries uint64       `json:"chain_entries"`

	// Visual layer: at-a-glance summary + tool legend for the step ribbon.
	Summary ReplaySummary      `json:"summary"`
	Tools   []ReplayToolLegend `json:"tools,omitempty"`
}

// handleUIReplay renders an engagement's kill chain as a step-by-step
// timeline — the "watch it work" view. Each tool invocation becomes a
// numbered step showing what was run, against what, the outcome, and any
// findings; the step that captured the flag is flagged. Below the
// timeline the audit-chain verification badge proves the replay is
// faithful to the cryptographically anchored record (not a reenactment).
func (s *Server) handleUIReplay(w http.ResponseWriter, r *http.Request) {
	view, err := s.buildReplayView(r.Context(), r.PathValue("id"))
	if errors.Is(err, engagement.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	view.Live = r.URL.Query().Get("live") == "1"
	s.renderTemplate(w, "replay.html", templateData{
		Title:    "Replay " + view.EngagementID,
		Operator: callerFromContext(r.Context()),
		Replay:   view,
	})
}

// handleReplayJSON is GET /v1/engagements/{id}/replay — the same
// kill-chain timeline as the UI page, as JSON, so external dashboards
// and demo tooling can drive their own visualization off the
// chain-sourced steps.
func (s *Server) handleReplayJSON(w http.ResponseWriter, r *http.Request) {
	view, err := s.buildReplayView(r.Context(), r.PathValue("id"))
	if errors.Is(err, engagement.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(view)
}

// handleUIReplayJSON is the cookie-authed twin of handleReplayJSON: the
// replay page's live view polls it (same-origin) to update the attack-path
// graphic in place — no full-page reload — while an engagement runs.
func (s *Server) handleUIReplayJSON(w http.ResponseWriter, r *http.Request) {
	view, err := s.buildReplayView(r.Context(), r.PathValue("id"))
	if errors.Is(err, engagement.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(view)
}

// buildReplayView reconstructs an engagement's kill chain from the audit
// chain: chronologically-ordered tool invocations, each annotated with
// the findings it produced and whether it captured the flag, plus the
// chain-verification status. Shared by the HTML page and JSON API.
func (s *Server) buildReplayView(ctx context.Context, id string) (*ReplayView, error) {
	eng, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}

	view := &ReplayView{EngagementID: id, State: string(eng.State), ChainStatus: "unverified"}
	view.DisplayTitle, view.DisplaySub = engagementDisplay(id)
	if s.auditRegistry == nil {
		return view, nil
	}

	rep, err := report.Build(ctx, id, report.BuildOptions{
		Store:         s.store,
		AuditRegistry: s.auditRegistry,
		EvidenceRoot:  s.evidenceRoot,
		EvidenceKeys:  s.evidenceKeys,
	})
	if err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}

	view.ChainEntries = rep.AuditChain.EntryCount
	switch {
	case rep.AuditChain.Verified:
		view.ChainStatus = "verified"
	case rep.AuditChain.VerifyDetail != "":
		view.ChainStatus = "fail: " + rep.AuditChain.VerifyDetail
	}
	if len(rep.CapturedFlags) > 0 {
		view.Flag = rep.CapturedFlags[0].Value
	}

	// Index findings by the invocation that produced them.
	findingsByInv := map[string][]string{}
	for _, f := range rep.Findings {
		label := f.Title
		if label == "" {
			label = f.Kind
		}
		findingsByInv[f.InvocationID] = append(findingsByInv[f.InvocationID], label)
	}

	// Chronological order — the kill chain as it actually unfolded.
	invs := make([]report.InvocationSummary, len(rep.Invocations))
	copy(invs, rep.Invocations)
	sort.SliceStable(invs, func(i, j int) bool {
		return invs[i].StartedAt.Before(invs[j].StartedAt)
	})

	for i, inv := range invs {
		step := ReplayStep{
			N:         i + 1,
			Tool:      inv.Tool,
			Target:    inv.Target,
			Command:   inv.Command,
			Rationale: inv.Rationale,
			Action:    inv.Action,
			ExitCode:  inv.ExitCode,
			Findings:  findingsByInv[inv.InvocationID],
			Timestamp: inv.StartedAt.UTC().Format("15:04:05Z"),
		}
		if inv.DurationMS > 0 {
			step.DurationS = formatDurationMS(inv.DurationMS)
		}
		view.Steps = append(view.Steps, step)
	}

	// Attribute each captured flag to the step that was actually running
	// when the flag was recorded — NOT the first invocation that merely
	// shares the flag's tool+asset. The flag_captured event's step_id is
	// plan-relative (it resets each replan) so it can't index the global
	// timeline; the capture timestamp can. We mark the invocation with the
	// greatest StartedAt at-or-before the capture time (the step in flight
	// when the flag landed). Falling back to the tool+asset heuristic only
	// when the timestamp is unusable keeps older chains rendering. One dot
	// per distinct flag.
	for ci := range rep.CapturedFlags {
		cf := rep.CapturedFlags[ci]
		idx := -1
		if !cf.Captured.IsZero() {
			for i := range invs {
				if !invs[i].StartedAt.After(cf.Captured) {
					idx = i // latest step started at/before the capture moment
				} else {
					break // invs is chronological; no later step qualifies
				}
			}
		}
		if idx < 0 { // no usable timestamp — fall back to first tool+asset match
			for i := range invs {
				if (cf.Tool == "" || cf.Tool == invs[i].Tool) &&
					(cf.Asset == "" || cf.Asset == invs[i].Target) {
					idx = i
					break
				}
			}
		}
		if idx >= 0 && idx < len(view.Steps) {
			view.Steps[idx].Captured = cf.Value
		}
	}

	// Visual layer: assign each distinct tool a stable color index (by
	// first appearance) for the step ribbon + legend, and compute the
	// at-a-glance summary (steps / tools / targets / total duration).
	toolColor := map[string]int{}
	targets := map[string]struct{}{}
	var totalMS int64
	for i := range view.Steps {
		st := &view.Steps[i]
		if _, ok := toolColor[st.Tool]; !ok {
			toolColor[st.Tool] = len(toolColor)
			view.Tools = append(view.Tools, ReplayToolLegend{Name: st.Tool, ColorIdx: toolColor[st.Tool]})
		}
		st.ColorIdx = toolColor[st.Tool]
		if st.Target != "" {
			targets[st.Target] = struct{}{}
		}
	}
	for _, inv := range invs {
		if inv.DurationMS > 0 {
			totalMS += inv.DurationMS
		}
	}
	view.Summary = ReplaySummary{
		StepCount:   len(view.Steps),
		ToolCount:   len(toolColor),
		TargetCount: len(targets),
		Captured:    view.Flag != "",
	}
	if totalMS > 0 {
		view.Summary.Duration = formatDurationMS(totalMS)
	}
	return view, nil
}

// formatDurationMS renders a millisecond duration compactly (e.g. "1.2s",
// "340ms").
func formatDurationMS(ms int64) string {
	if ms >= 1000 {
		return fmt.Sprintf("%.1fs", float64(ms)/1000.0)
	}
	return fmt.Sprintf("%dms", ms)
}
