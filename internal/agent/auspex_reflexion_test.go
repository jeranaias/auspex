package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/llm"
)

// TestProposeWithReflexion_BypassesWhenUnset confirms v0.5.3 backward
// compatibility: a Runner without a Reflexion bank wired in does NOT
// inject any block into the user prompt.
func TestProposeWithReflexion_BypassesWhenUnset(t *testing.T) {
	stub := &llm.StubClient{
		Responses: []llm.Response{{Content: goodPlan("baseline")}},
	}
	r := &Runner{
		Strategist:   &Strategist{Client: stub},
		EngagementID: "eng-reflexion-off",
		// Reflexion left nil
	}
	_, err := r.proposeWithVerifier(context.Background(), "find flag", nil)
	if err != nil {
		t.Fatalf("proposeWithVerifier: %v", err)
	}
	prompts := stub.Prompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 LLM call; got %d", len(prompts))
	}
	if strings.Contains(prompts[0], "Lessons from prior attempts") {
		t.Errorf("Reflexion off should NOT inject lessons block; prompt contained it")
	}
}

// TestProposeWithReflexion_InjectsLessons confirms that lessons recorded
// in the ReflexionBank for this engagement land in the user prompt.
func TestProposeWithReflexion_InjectsLessons(t *testing.T) {
	bank := NewReflexionBank()
	bank.Record("eng-reflexion-on", ReflexionLesson{
		Category: "value_grounding_violation",
		Severity: "must_avoid",
		Lesson:   "previous attempt hallucinated svc_admin credentials",
	})
	bank.Record("eng-reflexion-on", ReflexionLesson{
		Category: "wrapper_refused",
		Severity: "warn",
		Lesson:   "smbclient required -p PORT not password",
	})

	stub := &llm.StubClient{
		Responses: []llm.Response{{Content: goodPlan("with-lessons")}},
	}
	r := &Runner{
		Strategist:   &Strategist{Client: stub},
		EngagementID: "eng-reflexion-on",
		Reflexion:    bank,
	}
	_, err := r.proposeWithVerifier(context.Background(), "find flag", nil)
	if err != nil {
		t.Fatalf("proposeWithVerifier: %v", err)
	}
	prompts := stub.Prompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 LLM call; got %d", len(prompts))
	}
	p := prompts[0]
	if !strings.Contains(p, "Lessons from prior attempts") {
		t.Errorf("prompt must contain 'Lessons from prior attempts' header; got:\n%s",
			truncateForLog(p, 600))
	}
	if !strings.Contains(p, "hallucinated svc_admin") {
		t.Errorf("prompt must contain the lesson text; got:\n%s", truncateForLog(p, 600))
	}
	// must_avoid lessons should appear before warn lessons (severity-ranked).
	idxMustAvoid := strings.Index(p, "MUST_AVOID")
	idxWarn := strings.Index(p, "WARN")
	if idxMustAvoid < 0 || idxWarn < 0 {
		t.Errorf("expected both MUST_AVOID and WARN lessons in prompt; got idx=%d,%d",
			idxMustAvoid, idxWarn)
	} else if idxMustAvoid >= idxWarn {
		t.Errorf("MUST_AVOID should appear before WARN; got idx=%d,%d", idxMustAvoid, idxWarn)
	}
}

// TestProposeWithReflexion_PerEngagementIsolation confirms that lessons
// for engagement A do NOT bleed into engagement B's prompt.
func TestProposeWithReflexion_PerEngagementIsolation(t *testing.T) {
	bank := NewReflexionBank()
	bank.Record("eng-A", ReflexionLesson{
		Category: "value_grounding",
		Severity: "must_avoid",
		Lesson:   "do not invent credentials for eng-A",
	})
	bank.Record("eng-B", ReflexionLesson{
		Category: "wrapper_refused",
		Severity: "warn",
		Lesson:   "use -p PORT for eng-B's smbclient",
	})

	stub := &llm.StubClient{
		Responses: []llm.Response{{Content: goodPlan("a")}, {Content: goodPlan("b")}},
	}
	rA := &Runner{
		Strategist: &Strategist{Client: stub}, EngagementID: "eng-A", Reflexion: bank,
	}
	rB := &Runner{
		Strategist: &Strategist{Client: stub}, EngagementID: "eng-B", Reflexion: bank,
	}
	_, _ = rA.proposeWithVerifier(context.Background(), "find flag A", nil)
	_, _ = rB.proposeWithVerifier(context.Background(), "find flag B", nil)

	prompts := stub.Prompts()
	if len(prompts) != 2 {
		t.Fatalf("expected 2 prompts; got %d", len(prompts))
	}
	// eng-A's prompt should contain eng-A's lesson and NOT eng-B's lesson.
	if !strings.Contains(prompts[0], "invent credentials for eng-A") {
		t.Errorf("eng-A prompt missing its lesson:\n%s", truncateForLog(prompts[0], 400))
	}
	if strings.Contains(prompts[0], "use -p PORT for eng-B") {
		t.Errorf("eng-A prompt leaked eng-B's lesson")
	}
	if !strings.Contains(prompts[1], "use -p PORT for eng-B") {
		t.Errorf("eng-B prompt missing its lesson:\n%s", truncateForLog(prompts[1], 400))
	}
	if strings.Contains(prompts[1], "invent credentials for eng-A") {
		t.Errorf("eng-B prompt leaked eng-A's lesson")
	}
}

// TestProposeWithReflexion_EmptyBankNoBlock confirms that a wired
// bank with no lessons for the engagement does NOT inject an empty
// "Lessons from prior attempts" header (avoiding confusing the model
// with a useless section).
func TestProposeWithReflexion_EmptyBankNoBlock(t *testing.T) {
	bank := NewReflexionBank() // empty
	stub := &llm.StubClient{
		Responses: []llm.Response{{Content: goodPlan("empty-bank")}},
	}
	r := &Runner{
		Strategist: &Strategist{Client: stub}, EngagementID: "eng-no-lessons", Reflexion: bank,
	}
	_, _ = r.proposeWithVerifier(context.Background(), "find flag", nil)
	prompts := stub.Prompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 prompt; got %d", len(prompts))
	}
	if strings.Contains(prompts[0], "Lessons from prior attempts") {
		t.Errorf("empty bank should NOT inject the lessons header; got:\n%s",
			truncateForLog(prompts[0], 400))
	}
}
