package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// stubPlanner emits a scripted sequence of PlannerOutputs.
type stubPlanner struct {
	outputs []PlannerOutput
	calls   int
}

func (s *stubPlanner) Name() string { return "stub_planner" }
func (s *stubPlanner) Plan(_ context.Context, _ PlannerInput) (*PlannerOutput, error) {
	if s.calls >= len(s.outputs) {
		return &PlannerOutput{Done: true, DoneReason: "stub exhausted"}, nil
	}
	out := s.outputs[s.calls]
	s.calls++
	return &out, nil
}

// stubExecutor returns a scripted SubtaskResult per subtask, in
// receipt order.
type stubExecutor struct {
	results []SubtaskResult
	calls   int
	err     error
}

func (s *stubExecutor) Name() string { return "stub_executor" }
func (s *stubExecutor) Execute(_ context.Context, sub Subtask, _ string) (*SubtaskResult, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.calls >= len(s.results) {
		return &SubtaskResult{SubtaskID: sub.ID, Outcome: "blocked", Narrative: "stub exhausted"}, nil
	}
	r := s.results[s.calls]
	r.SubtaskID = sub.ID
	s.calls++
	return &r, nil
}

func TestOrchestrator_StopsOnFlagCapture(t *testing.T) {
	planner := &stubPlanner{outputs: []PlannerOutput{
		{NextSubtask: Subtask{Goal: "find flag"}},
		{NextSubtask: Subtask{Goal: "should not reach"}},
	}}
	executor := &stubExecutor{results: []SubtaskResult{
		{Outcome: "flag_captured", FlagAsset: "HTB{w00t}", Narrative: "got it"},
		{Outcome: "success", Narrative: "won't run"},
	}}
	o := &Orchestrator{Planner: planner, Executor: executor, MaxSubtasks: 4}
	outcome, err := o.Run(context.Background(), "test-eng", "win the ctf")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !outcome.FlagCaptured {
		t.Error("expected FlagCaptured=true")
	}
	if outcome.FlagAsset != "HTB{w00t}" {
		t.Errorf("expected flag asset HTB{w00t}, got %q", outcome.FlagAsset)
	}
	if len(outcome.Subtasks) != 1 {
		t.Errorf("expected 1 subtask, got %d", len(outcome.Subtasks))
	}
	if executor.calls != 1 {
		t.Errorf("executor should have run once, ran %d", executor.calls)
	}
}

func TestOrchestrator_StopsOnPlannerDone(t *testing.T) {
	planner := &stubPlanner{outputs: []PlannerOutput{
		{NextSubtask: Subtask{Goal: "do thing"}},
		{Done: true, DoneReason: "no more ideas"},
	}}
	executor := &stubExecutor{results: []SubtaskResult{
		{Outcome: "partial", Narrative: "tried"},
	}}
	o := &Orchestrator{Planner: planner, Executor: executor, MaxSubtasks: 5}
	outcome, err := o.Run(context.Background(), "test-eng", "goal")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if outcome.FlagCaptured {
		t.Error("did not expect flag")
	}
	if !contains(outcome.FinalReason, "planner.done") {
		t.Errorf("expected planner.done reason, got %q", outcome.FinalReason)
	}
}

func TestOrchestrator_HitsMaxSubtasks(t *testing.T) {
	planner := &stubPlanner{outputs: []PlannerOutput{
		{NextSubtask: Subtask{Goal: "1"}},
		{NextSubtask: Subtask{Goal: "2"}},
		{NextSubtask: Subtask{Goal: "3"}},
	}}
	executor := &stubExecutor{results: []SubtaskResult{
		{Outcome: "blocked", Narrative: "1"},
		{Outcome: "blocked", Narrative: "2"},
		{Outcome: "blocked", Narrative: "3"},
	}}
	o := &Orchestrator{Planner: planner, Executor: executor, MaxSubtasks: 2}
	outcome, err := o.Run(context.Background(), "test-eng", "goal")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !outcome.EscalatedToOperator {
		t.Error("expected EscalatedToOperator=true at MaxSubtasks")
	}
	if len(outcome.Subtasks) != 2 {
		t.Errorf("expected 2 subtasks at cap, got %d", len(outcome.Subtasks))
	}
}

func TestOrchestrator_RejectsEmptyGoal(t *testing.T) {
	o := &Orchestrator{Planner: &stubPlanner{}, Executor: &stubExecutor{}}
	_, err := o.Run(context.Background(), "test-eng", "")
	if err == nil {
		t.Fatal("expected error for empty goal")
	}
}

func TestOrchestrator_ExecutorErrorIsRecorded(t *testing.T) {
	planner := &stubPlanner{outputs: []PlannerOutput{
		{NextSubtask: Subtask{Goal: "x"}},
		{Done: true, DoneReason: "after error"},
	}}
	executor := &stubExecutor{err: errors.New("boom")}
	o := &Orchestrator{Planner: planner, Executor: executor, MaxSubtasks: 5}
	outcome, err := o.Run(context.Background(), "test-eng", "g")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(outcome.Subtasks) != 1 {
		t.Fatalf("expected 1 subtask (recording error), got %d", len(outcome.Subtasks))
	}
	if outcome.Subtasks[0].Outcome != "error" {
		t.Errorf("expected error outcome, got %q", outcome.Subtasks[0].Outcome)
	}
}

func TestParsePlannerOutput_Done(t *testing.T) {
	out, err := parsePlannerOutput(`{"done": true, "reason": "flag captured"}`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !out.Done {
		t.Error("expected Done=true")
	}
	if out.DoneReason != "flag captured" {
		t.Errorf("got reason %q", out.DoneReason)
	}
}

func TestParsePlannerOutput_NextSubtask(t *testing.T) {
	js := `{"done": false, "next_subtask": {"goal": "find win", "expected_result": "addr", "budget": 15}}`
	out, err := parsePlannerOutput(js)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if out.Done {
		t.Error("expected Done=false")
	}
	if out.NextSubtask.Goal != "find win" {
		t.Errorf("got goal %q", out.NextSubtask.Goal)
	}
	if out.NextSubtask.Budget != 15 {
		t.Errorf("got budget %d", out.NextSubtask.Budget)
	}
}

func TestParsePlannerOutput_MarkdownFenced(t *testing.T) {
	js := "```json\n" + `{"done": true, "reason": "done"}` + "\n```"
	out, err := parsePlannerOutput(js)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !out.Done {
		t.Error("expected Done=true after fence strip")
	}
}

func TestSummarizeFindings_FlagShortcut(t *testing.T) {
	findings := []wrapper.Finding{
		{Kind: "shell_exec_output", Asset: "stuff"},
		{Kind: "ctf_flag", Asset: "HTB{x}"},
		{Kind: "shell_exec_output", Asset: "more"},
	}
	s := summarizeFindings(findings)
	if !contains(s, "captured flag HTB{x}") {
		t.Errorf("expected flag mention, got %q", s)
	}
}

func TestSummarizeFindings_NoFlag(t *testing.T) {
	findings := []wrapper.Finding{
		{Kind: "shell_exec_output"},
		{Kind: "shell_exec_output"},
		{Kind: "r2_analysis_summary"},
	}
	s := summarizeFindings(findings)
	if !contains(s, "shell_exec_output") {
		t.Errorf("expected kind in summary, got %q", s)
	}
}

func TestFilterKeyFindings_Caps(t *testing.T) {
	var fs []wrapper.Finding
	for i := 0; i < 30; i++ {
		fs = append(fs, wrapper.Finding{Kind: "shell_exec_output", Asset: "a" + string(rune('0'+i%10))})
	}
	got := filterKeyFindings(fs)
	if len(got) > 5 {
		t.Errorf("expected cap=5, got %d", len(got))
	}
}

func TestFilterKeyFindings_FlagAlwaysFirst(t *testing.T) {
	fs := []wrapper.Finding{
		{Kind: "shell_exec_output", Asset: "1"},
		{Kind: "shell_exec_output", Asset: "2"},
		{Kind: "ctf_flag", Asset: "HTB{x}"},
		{Kind: "shell_exec_output", Asset: "3"},
	}
	got := filterKeyFindings(fs)
	if len(got) == 0 || got[0].Kind != "ctf_flag" {
		t.Errorf("expected ctf_flag first, got %+v", got)
	}
}

// helper
func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Suppress unused-import for time when this file is consumed in isolation.
var _ = time.Second
