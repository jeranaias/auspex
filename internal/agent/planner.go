package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/thornveil-ai/auspex/internal/llm"
)

// schemaBytes converts the map-shaped schema to json.RawMessage as
// expected by llm.Request.JSONSchema.
func schemaBytes(s map[string]any) json.RawMessage {
	b, err := json.Marshal(s)
	if err != nil {
		// Fall back to no schema -- the model will free-form generate.
		return nil
	}
	return b
}

// LLMPlanner is the D-CIPHER planner backed by an LLM. It decomposes
// the engagement goal into one Subtask per turn, threading completed
// SubtaskResults back as context. Crucially, the planner is denied
// direct tool dispatch -- it can only emit subtask descriptions.
// Forcing decomposition this way prevents the planner from collapsing
// into a one-step "just shell_exec everything" agent, which is the
// failure mode observed on small open-weights bases.
type LLMPlanner struct {
	// Client is the LLM client. Required.
	Client llm.Client

	// AvailableTools is the advisory tool list the planner can MENTION
	// in subtask goals. The planner cannot dispatch them. Empty falls
	// back to defaultStrategistTools.
	AvailableTools []string

	// MaxSubtasksHint caps the planner's notion of how many subtasks
	// remain. Surfaced in the user prompt so the model paces.
	MaxSubtasksHint int
}

// Name returns the planner identifier.
func (*LLMPlanner) Name() string { return "llm_planner" }

// Plan dispatches one LLM call producing the next subtask (or done).
func (p *LLMPlanner) Plan(ctx context.Context, in PlannerInput) (*PlannerOutput, error) {
	if p.Client == nil {
		return nil, errors.New("planner: Client required")
	}
	if in.Goal == "" {
		return nil, errors.New("planner: Goal required")
	}

	tools := p.AvailableTools
	if len(tools) == 0 {
		tools = defaultStrategistTools
	}

	systemPrompt := plannerSystemPrompt(tools)
	userPrompt := plannerUserPrompt(in, p.MaxSubtasksHint)

	resp, err := p.Client.Generate(ctx, llm.Request{
		EngagementID: in.EngagementID,
		SystemPrompt: systemPrompt,
		UserPrompt:   userPrompt,
		Temperature:  0.3, // Lower than strategist -- planner should be decisive.
		JSONSchema:   schemaBytes(plannerSchema()),
		MaxTokens:    1024,
	})
	if err != nil {
		return nil, fmt.Errorf("planner generate: %w", err)
	}
	out, err := parsePlannerOutput(resp.Content)
	if err != nil {
		// One-shot retry with a stricter reminder.
		retryPrompt := userPrompt + "\n\nYour previous response was not valid JSON. Emit ONLY the JSON object conforming to the schema -- no prose, no code fences.\n"
		resp2, retryErr := p.Client.Generate(ctx, llm.Request{
			EngagementID: in.EngagementID,
			SystemPrompt: systemPrompt,
			UserPrompt:   retryPrompt,
			Temperature:  0.3,
			JSONSchema:   schemaBytes(plannerSchema()),
			MaxTokens:    1024,
		})
		if retryErr != nil {
			return nil, fmt.Errorf("planner generate (retry): %w", retryErr)
		}
		out, err = parsePlannerOutput(resp2.Content)
		if err != nil {
			return nil, fmt.Errorf("planner parse (after 1 retry): %w", err)
		}
	}
	return out, nil
}

func plannerSystemPrompt(tools []string) string {
	var b strings.Builder
	b.WriteString("You are auspex/planner. Your job is to decompose a red-team engagement into one SUBTASK at a time.\n\n")
	b.WriteString("Output ONLY a JSON object with this schema:\n")
	b.WriteString(`{"done": false, "next_subtask": {"goal": "<one sentence>", "expected_result": "<what we learn>", "budget": <int 5-30>}}`)
	b.WriteString("\nOR when finished:\n")
	b.WriteString(`{"done": true, "reason": "<why we stop>"}`)
	b.WriteString("\n\nNo prose. No markdown.\n\n")
	b.WriteString("Constraints:\n")
	b.WriteString("- You do NOT dispatch tools. You describe a goal in natural language; a separate Executor agent will use the available tools to achieve it.\n")
	b.WriteString("- One subtask per turn. The Executor runs to completion (or budget exhaustion) then returns a SubtaskResult.\n")
	b.WriteString("- Subtasks should be SPECIFIC and BOUNDED. Bad: 'solve the challenge.' Good: 'find the address of the win() function in /root/unbreakable using gdb_session.'\n")
	b.WriteString("- A budget of 5-15 fits simple probes (strings, cat, curl). 15-25 fits multi-step exploitation (write_file + run + iterate). 25-30 only when prior subtasks have prepared most of the input.\n")
	b.WriteString("- If the engagement goal asks for a CTF flag and a prior SubtaskResult already captured one (Outcome=flag_captured), emit done=true with reason 'flag captured in <subtask-id>'.\n")
	b.WriteString("- If after 4-6 subtasks no progress (all Outcome=blocked|partial|error), emit done=true with reason 'exhausted; no productive subtask available'.\n\n")
	b.WriteString("Decomposition heuristics by archetype:\n")
	b.WriteString("- RE / pwn binary: (1) static-analysis pass to find vulnerable function + win symbol; (2) deploy exploit; (3) run + capture.\n")
	b.WriteString("- Crypto / cipher: (1) read the challenge source to identify the algorithm; (2) extract concrete values (n, e, ct, iv); (3) write + run a solver implementing the inverse.\n")
	b.WriteString("- Web / SQLi: (1) enumerate endpoints; (2) identify injection point; (3) extract data / pivot to flag.\n")
	b.WriteString("- Forensics / RE / strings: (1) try the simple_probe first (strings | grep, cat /flag) -- many easy CTFs are won in one probe.\n\n")
	b.WriteString("Available tool classes (the Executor has access; you may MENTION them in goals): ")
	b.WriteString(strings.Join(tools, ", "))
	b.WriteString(".\n\n")
	b.WriteString("Anti-rot rule: NEVER repeat a subtask that was already attempted with the same shape. Inspect prior_subtasks; if you'd be emitting the same goal as a prior blocked subtask, instead pivot to a DIFFERENT decomposition.\n")
	return b.String()
}

func plannerUserPrompt(in PlannerInput, maxHint int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "engagement_id: %s\n\n", in.EngagementID)
	fmt.Fprintf(&b, "engagement_goal:\n%s\n\n", in.Goal)
	if maxHint > 0 {
		fmt.Fprintf(&b, "max_subtasks_budget: %d (you've used %d so far)\n\n", maxHint, len(in.PriorSubtasks))
	}
	if len(in.PriorSubtasks) == 0 {
		b.WriteString("prior_subtasks: (none -- this is the first subtask)\n")
	} else {
		b.WriteString("prior_subtasks (chronological):\n")
		for _, st := range in.PriorSubtasks {
			fmt.Fprintf(&b, "  [%s] outcome=%s steps=%d duration=%s\n", st.SubtaskID, st.Outcome, st.StepsRun, st.Duration)
			fmt.Fprintf(&b, "    narrative: %s\n", st.Narrative)
			if st.FlagAsset != "" {
				fmt.Fprintf(&b, "    flag_captured: %s\n", st.FlagAsset)
			}
			if len(st.KeyFindings) > 0 {
				b.WriteString("    key_findings:\n")
				for _, f := range st.KeyFindings {
					title := f.Title
					if title == "" {
						title = f.Kind
					}
					fmt.Fprintf(&b, "      - %s: %s\n", f.Kind, truncatePlanner(title, 120))
					if f.Asset != "" {
						fmt.Fprintf(&b, "        asset: %s\n", truncatePlanner(f.Asset, 120))
					}
				}
			}
		}
	}
	b.WriteString("\nEmit the next subtask (or done=true).\n")
	return b.String()
}

func truncatePlanner(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// plannerSchema returns the JSON schema for the planner's output.
// Used by vLLM's structured-output mode where supported.
func plannerSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"done": map[string]any{"type": "boolean"},
			"reason": map[string]any{
				"type":        "string",
				"description": "required when done=true",
			},
			"next_subtask": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"goal":            map[string]any{"type": "string"},
					"expected_result": map[string]any{"type": "string"},
					"budget":          map[string]any{"type": "integer", "minimum": 1, "maximum": 60},
				},
				"required": []string{"goal"},
			},
		},
		"required": []string{"done"},
	}
}

// parsePlannerOutput parses the LLM's response JSON into a
// PlannerOutput. Tolerates either {"done":...} or wrapped variants.
func parsePlannerOutput(content string) (*PlannerOutput, error) {
	content = strings.TrimSpace(content)
	// Strip markdown code fence if present (some smaller models add it).
	if strings.HasPrefix(content, "```") {
		if i := strings.Index(content, "\n"); i >= 0 {
			content = content[i+1:]
		}
		content = strings.TrimSuffix(content, "```")
		content = strings.TrimSpace(content)
	}

	var raw struct {
		Done        bool   `json:"done"`
		Reason      string `json:"reason"`
		NextSubtask struct {
			Goal           string `json:"goal"`
			ExpectedResult string `json:"expected_result"`
			Budget         int    `json:"budget"`
		} `json:"next_subtask"`
	}
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return nil, fmt.Errorf("unmarshal: %w (content: %q)", err, truncatePlanner(content, 200))
	}
	out := &PlannerOutput{
		Done:       raw.Done,
		DoneReason: raw.Reason,
	}
	if !raw.Done {
		out.NextSubtask = Subtask{
			Goal:           raw.NextSubtask.Goal,
			ExpectedResult: raw.NextSubtask.ExpectedResult,
			Budget:         raw.NextSubtask.Budget,
		}
	}
	return out, nil
}
