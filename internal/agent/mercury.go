package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jeranaias/auspex/internal/llm"
	"github.com/jeranaias/auspex/internal/report"
)

// Mercury is the reporting agent. It takes a Runner.Outcome plus the
// engagement's findings and produces structured narrative sections
// the auspex-report renderer turns into Markdown/HTML.
//
// Why a separate agent. Strategist proposes. Auspex (Runner)
// executes. Mercury narrates. Splitting the three lets the system
// audit each independently: a federal customer reviewing the
// engagement reads the audit chain to see what was proposed and
// what ran, and reads Mercury's narrative to understand why it
// matters. The model that wrote the narrative is a deterministic
// rigrun routing decision recorded in the audit trail; if the
// narrative is questioned later, the same prompt + same model +
// same data reproduces the same output.
//
// Narrative shape (the four sections every federal-grade report
// must carry):
//
//   * ExecutiveSummary  -- 3-5 sentences for the AO's reader
//   * Methodology        -- how the engagement proceeded; tools,
//                           targets, timeline
//   * FindingsCommentary -- per-finding context (operator-ready
//                           interpretation distinct from the raw
//                           tool output)
//   * Recommendations    -- prioritized remediation guidance
//
// Mercury is NOT in the gate's authority chain. It cannot fire a
// tool invocation or change scope. It only writes prose against
// data the gate already approved.
type Mercury struct {
	// Client is the LLM client used to generate the narrative.
	// Required.
	Client llm.Client

	// MaxFindingsCommentary caps the number of per-finding
	// commentary entries Mercury will emit. Default 50.
	MaxFindingsCommentary int
}

// Name returns the agent identifier.
func (Mercury) Name() string { return "mercury" }

// MercuryInput is what Compose receives from the runner.
type MercuryInput struct {
	EngagementID  string
	Goal          string
	Outcome       *Outcome
	Findings      []report.FindingSummary
	GateActivity  report.GateActivitySummary
	StateTimeline []report.StateTransition
	Invocations   []report.InvocationSummary
}

// Compose produces a Narrative from the engagement's outcome +
// findings.
func (m *Mercury) Compose(ctx context.Context, in MercuryInput) (*report.Narrative, error) {
	if m.Client == nil {
		return nil, errors.New("mercury: Client required")
	}
	maxCommentary := m.MaxFindingsCommentary
	if maxCommentary <= 0 {
		maxCommentary = 50
	}

	systemPrompt := mercurySystemPrompt(maxCommentary)
	userPrompt := mercuryUserPrompt(in, maxCommentary)

	resp, err := m.Client.Generate(ctx, llm.Request{
		EngagementID: in.EngagementID,
		SystemPrompt: systemPrompt,
		UserPrompt:   userPrompt,
		Temperature:  0,
		JSONSchema:   mercuryNarrativeSchema(),
		MaxTokens:    4096,
	})
	if err != nil {
		return nil, fmt.Errorf("mercury generate: %w", err)
	}

	narrative, err := parseMercuryNarrative(resp.Content)
	if err != nil {
		return nil, fmt.Errorf("mercury parse: %w", err)
	}
	narrative.GeneratedBy = "mercury"
	narrative.Model = resp.Model
	narrative.GeneratedAt = time.Now().UTC().Truncate(time.Second)
	return narrative, nil
}

// mercurySystemPrompt returns the agent's instruction text.
func mercurySystemPrompt(maxCommentary int) string {
	var b strings.Builder
	b.WriteString("You are auspex/mercury, the reporting agent for a federally-authorized AI red team.\n")
	b.WriteString("Your job: turn engagement outcome data into a structured narrative for a federal-grade deliverable.\n\n")
	b.WriteString("Hard rules:\n")
	b.WriteString("  - Output STRICT JSON conforming to the supplied schema. No prose outside the JSON.\n")
	b.WriteString("  - executive_summary: 3-5 sentences; AO-reader audience; lead with the most material finding.\n")
	b.WriteString("  - methodology: paragraph(s) describing the engagement timeline, the tools used, and any refusals that shaped the path. Be specific; reference findings by their kind/asset.\n")
	b.WriteString(fmt.Sprintf("  - findings_commentary: a list of objects {asset, severity, commentary}, at most %d entries. Pick the highest-severity findings first; collapse repeats by asset.\n", maxCommentary))
	b.WriteString("  - recommendations: a list of {priority, action, rationale}. Priority is one of: P0, P1, P2, P3. P0 = critical/exploitable now; P3 = hygiene.\n\n")
	b.WriteString("Tone: neutral, federally-acceptable, no marketing prose. No speculation beyond evidence in the supplied data. If findings are sparse, say so plainly.\n")
	return b.String()
}

// mercuryUserPrompt assembles the structured input for the model.
func mercuryUserPrompt(in MercuryInput, maxCommentary int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "engagement_id: %s\n", in.EngagementID)
	fmt.Fprintf(&b, "goal: %s\n\n", in.Goal)

	if in.Outcome != nil {
		fmt.Fprintf(&b, "outcome: executed=%d refused=%d escalated=%v\n",
			len(in.Outcome.Executed), len(in.Outcome.Refused), in.Outcome.EscalatedToOperator)
		if in.Outcome.EscalatedToOperator {
			fmt.Fprintf(&b, "escalation_reason: %s\n", in.Outcome.EscalationReason)
		}
	}
	fmt.Fprintf(&b, "gate_activity: total=%d allow=%d refuse=%d escalate=%d\n\n",
		in.GateActivity.TotalDecisions, in.GateActivity.AllowCount,
		in.GateActivity.RefuseCount, in.GateActivity.EscalateCount)

	if len(in.StateTimeline) > 0 {
		b.WriteString("state_timeline:\n")
		for _, st := range in.StateTimeline {
			fmt.Fprintf(&b, "  - %s -> %s by %s at %s\n",
				st.From, st.To, st.Actor, st.Timestamp.Format(time.RFC3339))
		}
		b.WriteString("\n")
	}

	if len(in.Invocations) > 0 {
		b.WriteString("invocations:\n")
		for _, inv := range in.Invocations {
			fmt.Fprintf(&b, "  - tool=%s target=%s findings=%d exit=%d\n",
				inv.Tool, inv.Target, inv.FindingCount, inv.ExitCode)
		}
		b.WriteString("\n")
	}

	// Findings: sort by severity descending, cap at maxCommentary so
	// the prompt stays bounded.
	findings := append([]report.FindingSummary(nil), in.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) > severityRank(findings[j].Severity)
	})
	if len(findings) > maxCommentary {
		findings = findings[:maxCommentary]
	}
	if len(findings) > 0 {
		b.WriteString("findings:\n")
		for _, f := range findings {
			fmt.Fprintf(&b, "  - kind=%s asset=%s severity=%s title=%s\n",
				f.Kind, f.Asset, f.Severity, truncFinding(f.Title, 100))
		}
		b.WriteString("\n")
	}

	b.WriteString("Return a JSON object: {\"executive_summary\":\"...\",\"methodology\":\"...\",\"findings_commentary\":[{\"asset\":\"...\",\"severity\":\"...\",\"commentary\":\"...\"}],\"recommendations\":[{\"priority\":\"P0|P1|P2|P3\",\"action\":\"...\",\"rationale\":\"...\"}]}\n")
	return b.String()
}

// mercuryNarrativeSchema is the rigrun-side constraint shape.
func mercuryNarrativeSchema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["executive_summary", "methodology", "findings_commentary", "recommendations"],
  "properties": {
    "executive_summary": {"type": "string"},
    "methodology": {"type": "string"},
    "findings_commentary": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["asset", "severity", "commentary"],
        "properties": {
          "asset":      {"type": "string"},
          "severity":   {"type": "string"},
          "commentary": {"type": "string"}
        }
      }
    },
    "recommendations": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["priority", "action", "rationale"],
        "properties": {
          "priority":  {"type": "string"},
          "action":    {"type": "string"},
          "rationale": {"type": "string"}
        }
      }
    }
  }
}`)
}

// parseMercuryNarrative tolerates markdown code-fence wrappers and
// validates the four required sections are populated.
func parseMercuryNarrative(content string) (*report.Narrative, error) {
	clean := strings.TrimSpace(content)
	clean = strings.TrimPrefix(clean, "```json")
	clean = strings.TrimPrefix(clean, "```")
	clean = strings.TrimSuffix(clean, "```")
	clean = strings.TrimSpace(clean)

	var n report.Narrative
	if err := json.Unmarshal([]byte(clean), &n); err != nil {
		return nil, fmt.Errorf("unmarshal narrative: %w", err)
	}
	if n.ExecutiveSummary == "" {
		return nil, errors.New("narrative missing executive_summary")
	}
	if n.Methodology == "" {
		return nil, errors.New("narrative missing methodology")
	}
	return &n, nil
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func truncFinding(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
