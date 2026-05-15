package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jeranaias/auspex/internal/wrapper"
)

// RunnerFactory builds a fresh Runner for one subtask. The Orchestrator
// calls this once per subtask so each subtask runs with empty
// PriorFindings (anti-context-rot per D-CIPHER).
//
// The factory takes a goal so the caller can wire a Runner with the
// subtask's goal pre-bound (matching the Strategist.Propose contract).
// The returned Runner is single-use; the orchestrator runs it once
// via Runner.Run(ctx, subtask.Goal) and discards it.
type RunnerFactory func(engagementID string) *Runner

// LoopExecutor is the production Executor: it builds a fresh Runner
// per subtask via the supplied RunnerFactory, then delegates to
// Runner.Run for one subtask's execution. The Runner's existing
// findings-driven replan and refusal-driven critique loops both
// run *within* the subtask, but the PriorFindings reset at subtask
// boundaries -- the D-CIPHER invariant.
//
// Budget enforcement: Run accepts a context that the orchestrator
// caps per-subtask via Subtask.Budget (converted to a step cap on
// the Runner; the Executor also enforces a wall-clock cap via
// context.WithTimeout).
type LoopExecutor struct {
	// Factory builds a Runner per subtask. Required.
	Factory RunnerFactory

	// SubtaskTimeout caps the wall-clock per subtask. Defaults to
	// 5 minutes. The orchestrator's overall timeout is independent.
	SubtaskTimeout time.Duration
}

// Name returns the executor identifier.
func (e *LoopExecutor) Name() string { return "loop_executor" }

// Execute runs one subtask via a fresh Runner.
func (e *LoopExecutor) Execute(ctx context.Context, sub Subtask, engagementID string) (*SubtaskResult, error) {
	if e.Factory == nil {
		return nil, errors.New("loop_executor: Factory required")
	}
	if sub.Goal == "" {
		return nil, errors.New("loop_executor: subtask Goal required")
	}
	timeout := e.SubtaskTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now().UTC()
	runner := e.Factory(engagementID)
	if runner == nil {
		return nil, errors.New("loop_executor: Factory returned nil")
	}

	out, err := runner.Run(subCtx, sub.Goal)
	dur := time.Since(start)
	if err != nil {
		return &SubtaskResult{
			SubtaskID: sub.ID,
			Outcome:   "error",
			Narrative: fmt.Sprintf("runner error: %v", err),
			Duration:  dur,
		}, nil
	}
	if out == nil {
		return &SubtaskResult{
			SubtaskID: sub.ID,
			Outcome:   "error",
			Narrative: "runner returned nil outcome",
			Duration:  dur,
		}, nil
	}

	all := collectFindings(out.Executed)
	res := &SubtaskResult{
		SubtaskID:   sub.ID,
		StepsRun:    len(out.Executed),
		Duration:    dur,
		KeyFindings: filterKeyFindings(all),
	}

	// Did any executed step produce a ctf_flag?
	for _, f := range all {
		if f.Kind == "ctf_flag" {
			res.Outcome = "flag_captured"
			res.FlagAsset = f.Asset
			res.Narrative = fmt.Sprintf("captured flag %s in subtask %q (%d steps)", f.Asset, sub.Goal, len(out.Executed))
			return res, nil
		}
	}

	// Classify the non-flag outcome.
	if out.EscalatedToOperator {
		switch {
		case len(out.Executed) == 0:
			res.Outcome = "blocked"
			res.Narrative = fmt.Sprintf("agent could not propose any executable step for goal %q; reason: %s", sub.Goal, out.EscalationReason)
		case len(out.Refused) > 0:
			res.Outcome = "blocked"
			res.Narrative = fmt.Sprintf("subtask %q hit %d refusals; last reason: %s", sub.Goal, len(out.Refused), out.EscalationReason)
		default:
			res.Outcome = "partial"
			res.Narrative = fmt.Sprintf("subtask %q ran %d steps but did not capture flag; escalation: %s", sub.Goal, len(out.Executed), out.EscalationReason)
		}
		return res, nil
	}

	// Clean completion without flag = the agent decided no more
	// useful steps. Classify as success only if findings are
	// non-trivial; otherwise partial.
	if len(all) > 0 {
		res.Outcome = "success"
		res.Narrative = fmt.Sprintf("subtask %q completed in %d steps: %s", sub.Goal, len(out.Executed), summarizeFindings(all))
	} else {
		res.Outcome = "partial"
		res.Narrative = fmt.Sprintf("subtask %q completed without informative findings", sub.Goal)
	}
	return res, nil
}

// filterKeyFindings returns the most informative findings from a run,
// capped to keep the SubtaskResult compact. Priority:
//  1. Any ctf_flag (these always go through)
//  2. Findings of high severity
//  3. Findings whose Kind is in a curated "important kinds" set
//     (function table from gdb, embedded strings from radare2, etc.)
//  4. Otherwise: first 3 findings in chronological order
//
// Cap of 5 findings keeps planner-side context bounded.
func filterKeyFindings(findings []wrapper.Finding) []wrapper.Finding {
	if len(findings) == 0 {
		return nil
	}
	const cap = 5
	out := make([]wrapper.Finding, 0, cap)
	seen := map[string]struct{}{}

	add := func(f wrapper.Finding) {
		if len(out) >= cap {
			return
		}
		key := f.Kind + "|" + f.Asset
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, f)
	}

	// 1. ctf_flag findings
	for _, f := range findings {
		if f.Kind == "ctf_flag" || f.Kind == "solver_hallucinated_flag" {
			add(f)
		}
	}
	// 2. high severity
	for _, f := range findings {
		if f.Severity == "high" || f.Severity == "critical" {
			add(f)
		}
	}
	// 3. curated important kinds
	importantKinds := map[string]struct{}{
		"r2_analysis_summary":  {},
		"gdb_analysis_summary": {},
		"gdb_session_event":    {},
		"sage_result":          {},
		"file_written":         {},
		"tech_detection":       {},
		"service":              {},
		"http_match":           {},
		"nuclei_match":         {},
	}
	for _, f := range findings {
		if _, ok := importantKinds[f.Kind]; ok {
			add(f)
		}
	}
	// 4. fill remaining slots in chronological order
	for _, f := range findings {
		add(f)
	}
	return out
}
