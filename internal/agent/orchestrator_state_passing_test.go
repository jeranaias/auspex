package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// goalCapturingExecutor records the executor goal text it was handed
// for every subtask, so we can assert what the orchestrator actually
// composed.
type goalCapturingExecutor struct {
	results       []SubtaskResult
	calls         int
	capturedGoals []string
}

func (e *goalCapturingExecutor) Name() string { return "goal_capturing_executor" }
func (e *goalCapturingExecutor) Execute(_ context.Context, sub Subtask, _ string) (*SubtaskResult, error) {
	e.capturedGoals = append(e.capturedGoals, sub.Goal)
	if e.calls >= len(e.results) {
		return &SubtaskResult{SubtaskID: sub.ID, Outcome: "blocked", Narrative: "stub exhausted"}, nil
	}
	r := e.results[e.calls]
	r.SubtaskID = sub.ID
	e.calls++
	return &r, nil
}

// End-to-end check that the orchestrator threads load-bearing
// findings from subtask N into subtask N+1's goal text. This is the
// D-CIPHER state-passing fix the v23 hallucinated-cracked-pass class
// demanded.
func TestOrchestrator_ThreadsCredentialsIntoNextSubtaskGoal(t *testing.T) {
	planner := &stubPlanner{outputs: []PlannerOutput{
		{NextSubtask: Subtask{Goal: "kerberoast the SPN-bearing service account"}},
		{NextSubtask: Subtask{Goal: "use the cracked credential to enumerate shares"}},
		{Done: true, DoneReason: "test complete"},
	}}
	executor := &goalCapturingExecutor{results: []SubtaskResult{
		{
			Outcome: "success",
			KeyFindings: []wrapper.Finding{
				{
					Kind:  "valid_credential",
					Asset: "svc_sql@LAB.LOCAL",
					Detail: map[string]any{
						"username":         "svc_sql",
						"cracked_password": "Summer2025!",
					},
				},
			},
		},
		{Outcome: "success"},
	}}
	o := &Orchestrator{Planner: planner, Executor: executor, MaxSubtasks: 5}

	if _, err := o.Run(context.Background(), "eng-test", "compromise the LAB.LOCAL domain"); err != nil {
		t.Fatalf("orchestrator: %v", err)
	}

	if len(executor.capturedGoals) < 2 {
		t.Fatalf("expected at least 2 executor invocations, got %d", len(executor.capturedGoals))
	}

	// Subtask 1 must NOT have a CAPTURED STATE block (no priors yet).
	if strings.Contains(executor.capturedGoals[0], "CAPTURED STATE FROM PRIOR SUBTASKS") {
		t.Errorf("subtask 1 goal should have no captured-state block:\n%s", executor.capturedGoals[0])
	}

	// Subtask 2 MUST surface the credential + cracked password.
	g2 := executor.capturedGoals[1]
	for _, want := range []string{
		"CAPTURED STATE FROM PRIOR SUBTASKS",
		"valid_credential",
		"svc_sql@LAB.LOCAL",
		"Summer2025!",
	} {
		if !strings.Contains(g2, want) {
			t.Errorf("subtask 2 goal missing %q\n---\n%s", want, g2)
		}
	}
}

// v0.4.22 D-CIPHER state-passing: load-bearing findings from prior
// subtasks must be threaded into the next executor's goal text so the
// strategist can ground its calls on real values instead of
// hallucinating placeholders ("cracked_pass", "<password>").
func TestRenderPriorStateForExecutor_SurfacesCredsAndHashes(t *testing.T) {
	priors := []SubtaskResult{
		{
			SubtaskID: "st-1",
			Outcome:   "success",
			KeyFindings: []wrapper.Finding{
				{
					Kind:  "kerberoast_hash",
					Asset: "svc_sql@LAB.LOCAL",
					Title: "Kerberoast TGS-REP",
					Detail: map[string]any{
						"hash":     "$krb5tgs$23$*svc_sql$LAB.LOCAL$lab.local/svc_sql*$abc123deadbeef",
						"username": "svc_sql",
					},
				},
				// Recon noise that must NOT bleed into the prompt:
				{Kind: "open_port", Asset: "10.20.0.10:445"},
				{Kind: "http_status", Asset: "200"},
			},
		},
		{
			SubtaskID: "st-2",
			Outcome:   "success",
			KeyFindings: []wrapper.Finding{
				{
					Kind:  "valid_credential",
					Asset: "svc_sql@LAB.LOCAL",
					Detail: map[string]any{
						"username":         "svc_sql",
						"cracked_password": "Summer2025!",
					},
				},
			},
		},
	}

	out := renderPriorStateForExecutor(priors)

	if out == "" {
		t.Fatal("expected non-empty rendered state when load-bearing findings present")
	}
	for _, want := range []string{
		"CAPTURED STATE FROM PRIOR SUBTASKS",
		"st-1",
		"st-2",
		"kerberoast_hash",
		"svc_sql@LAB.LOCAL",
		"$krb5tgs$23$*svc_sql",
		"valid_credential",
		"Summer2025!",
		"cracked_pass", // the placeholder we explicitly warn against
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered state missing %q\n---\n%s", want, out)
		}
	}
	// Recon volume must be filtered out.
	for _, ban := range []string{"open_port", "http_status"} {
		if strings.Contains(out, ban) {
			t.Errorf("rendered state should NOT include recon-volume kind %q\n---\n%s", ban, out)
		}
	}
}

// Empty prior list yields empty string so the orchestrator's goal
// composition is a no-op on subtask 1.
func TestRenderPriorStateForExecutor_EmptyPriors(t *testing.T) {
	if got := renderPriorStateForExecutor(nil); got != "" {
		t.Errorf("expected empty string for nil priors, got %q", got)
	}
	if got := renderPriorStateForExecutor([]SubtaskResult{}); got != "" {
		t.Errorf("expected empty string for empty priors, got %q", got)
	}
}

// Priors with only recon-volume findings produce an empty block --
// nothing load-bearing means nothing to surface.
func TestRenderPriorStateForExecutor_OnlyReconYieldsEmpty(t *testing.T) {
	priors := []SubtaskResult{
		{
			SubtaskID: "st-1",
			Outcome:   "success",
			KeyFindings: []wrapper.Finding{
				{Kind: "open_port", Asset: "10.20.0.10:80"},
				{Kind: "http_status", Asset: "404"},
			},
		},
	}
	if got := renderPriorStateForExecutor(priors); got != "" {
		t.Errorf("recon-only priors should yield empty rendered state, got %q", got)
	}
}

// v0.4.26: hallucination_blocked findings (synthesized by the
// LoopExecutor from VALUE_NOT_GROUNDED critiques) must thread into
// the next subtask's goal text so the planner sees the explicit
// corrective_action.
func TestRenderPriorStateForExecutor_SurfacesHallucinationBlocked(t *testing.T) {
	priors := []SubtaskResult{
		{
			SubtaskID: "st-1",
			Outcome:   "blocked",
			KeyFindings: []wrapper.Finding{
				{
					Kind:  "hallucination_blocked",
					Asset: "netexec",
					Title: "Runner refused netexec step: hallucinated NTLM hash",
					Detail: map[string]any{
						"step_id":           "step_7",
						"hallucinated_kind": "ntlm_hash",
						"corrective_action": "dispatch impacket secretsdump-ntds with VALID Administrator credentials BEFORE composing pass-the-hash calls",
					},
				},
			},
		},
	}
	out := renderPriorStateForExecutor(priors)
	if !strings.Contains(out, "hallucination_blocked") {
		t.Errorf("rendered state must surface hallucination_blocked:\n%s", out)
	}
	if !strings.Contains(out, "secretsdump") {
		t.Errorf("rendered state must include the corrective_action prose pointing at secretsdump:\n%s", out)
	}
}

// Long detail values are truncated so the prompt doesn't bloat.
func TestRenderPriorStateForExecutor_TruncatesLongDetail(t *testing.T) {
	huge := strings.Repeat("A", 1000)
	priors := []SubtaskResult{
		{
			SubtaskID: "st-1",
			Outcome:   "success",
			KeyFindings: []wrapper.Finding{
				{
					Kind:  "valid_credential",
					Asset: "alice@LAB.LOCAL",
					Detail: map[string]any{
						"stdout_preview": huge,
					},
				},
			},
		},
	}
	out := renderPriorStateForExecutor(priors)
	if strings.Count(out, "A") > 220 {
		t.Errorf("expected stdout_preview to be truncated to ~200 chars, got %d A's", strings.Count(out, "A"))
	}
	if !strings.Contains(out, "...") {
		t.Errorf("expected truncation ellipsis in output:\n%s", out)
	}
}
