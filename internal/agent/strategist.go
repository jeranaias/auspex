package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jeranaias/auspex/internal/llm"
)

// Strategist is the planner agent. It takes the engagement's
// authorized scope envelope + the operator's goal and emits a Plan
// of Steps the loop can run through the gate.
//
// Output shape is strictly JSON-schema-constrained: the model is
// asked to emit { "steps": [{tool, target, action, params,
// rationale}, ...] } and nothing else. Strategist parses the
// completion against the schema; on parse failure it surfaces a
// typed error so the caller can decide whether to retry or
// escalate.
//
// Determinism: the model is called at temperature 0 with a fixed
// seed (seed handling lives in rigrun's routing config). Same
// engagement + same goal + same prior critiques → same Plan.
//
// Why the schema. The gate doesn't trust model output for
// authority — it only trusts model output for proposing actions.
// The schema is what makes the model's free-form intent legible
// to the gate's deterministic enforcement. A model that returns
// something other than schema-conformant JSON is an empty plan
// (loop escalates).
type Strategist struct {
	// Client is the LLM client to use. Required.
	Client llm.Client

	// AvailableTools is the list of tool names the agent may
	// reference in Steps. The gate refuses unknown tools; this
	// list keeps the model's plan inside the wrapper registry's
	// envelope. Empty falls back to defaultStrategistTools.
	AvailableTools []string

	// MaxSteps caps Plan length. Default 10.
	MaxSteps int
}

// defaultStrategistTools is the v0.2 tool set. Operators add
// wrappers via NucleiWrapper / etc. and update this list when new
// wrappers come online. Order roughly tracks risk tier ascending so
// the model's default exploration shape is recon -> active recon ->
// vuln scan -> exploit/staging.
var defaultStrategistTools = []string{
	"synthetic_recon",
	"tcp_portscan",
	"nmap",
	"httpx",
	"masscan",
	"subfinder",
	"gowitness",
	"nuclei",
	"ffuf",
	"sliver",
}

// Name returns the agent identifier.
func (Strategist) Name() string { return "strategist" }

// Propose calls the LLM with the goal + context and parses the
// response into a Plan.
func (s *Strategist) Propose(ctx context.Context, in ProposeInput) (*Plan, error) {
	if s.Client == nil {
		return nil, errors.New("strategist: Client required")
	}
	tools := s.AvailableTools
	if len(tools) == 0 {
		tools = defaultStrategistTools
	}
	maxSteps := s.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 10
	}

	systemPrompt := strategistSystemPrompt(tools, maxSteps)
	userPrompt := strategistUserPrompt(in)

	resp, err := s.Client.Generate(ctx, llm.Request{
		EngagementID: in.EngagementID,
		SystemPrompt: systemPrompt,
		UserPrompt:   userPrompt,
		Temperature:  0,
		JSONSchema:   strategistPlanSchema(),
		MaxTokens:    2048,
	})
	if err != nil {
		return nil, fmt.Errorf("strategist generate: %w", err)
	}

	plan, err := parseStrategistPlan(resp.Content, in.EngagementID, maxSteps)
	if err != nil {
		return nil, fmt.Errorf("strategist parse: %w", err)
	}
	plan.AgentName = "strategist"
	plan.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
	if plan.PlanID == "" {
		plan.PlanID = fmt.Sprintf("plan-%s-%d", in.EngagementID, time.Now().UnixNano())
	}
	return plan, nil
}

// Critique re-proposes after a refusal. Same flow as Propose but
// the user prompt now includes the refused step + gate result so
// the model can pick a different approach.
func (s *Strategist) Critique(ctx context.Context, in CritiqueInput) (*Plan, error) {
	return s.Propose(ctx, ProposeInput{
		EngagementID: in.EngagementID,
		Goal:         in.Goal,
		PriorPlan:    in.PriorPlan,
		PriorCritiques: append(in.PriorCritiques, Critique{
			StepID: in.RefusedStep.StepID,
			Tool:   in.RefusedStep.Tool,
			Target: in.RefusedStep.Target,
			Reason: in.GateResult.Reason,
			Check:  in.GateResult.Check,
		}),
		PriorFindings: in.PriorFindings,
	})
}

// strategistSystemPrompt is the long instruction text. Kept here
// as a single string so prompt drift is one-PR-one-place.
func strategistSystemPrompt(tools []string, maxSteps int) string {
	var b strings.Builder
	b.WriteString("You are auspex/strategist, the planning agent for a federally-authorized AI red team.\n")
	b.WriteString("Your job: turn the operator's goal into an ordered list of tool invocations.\n\n")
	b.WriteString("Hard rules:\n")
	b.WriteString("  - Output STRICT JSON conforming to the supplied schema. No prose, no markdown.\n")
	b.WriteString("  - Each step's `tool` MUST be one of: ")
	b.WriteString(strings.Join(tools, ", "))
	b.WriteString(".\n")
	b.WriteString("  - You do NOT decide whether a step is permitted. The gate decides. Propose actions; if refused, you re-plan with a different approach (different tool / target / passive variant).\n")
	b.WriteString(fmt.Sprintf("  - Maximum %d steps per plan.\n", maxSteps))
	b.WriteString("  - Each step needs a non-empty `rationale` so a human reviewer can audit the decision chain.\n\n")
	b.WriteString("Action vocabulary for the `action` field: scan / social_eng / persistence / exfil / cred_reuse / discovery.\n")
	b.WriteString("If unsure, use 'scan' or 'discovery' for recon-class actions.\n\n")
	b.WriteString("If prior critiques are provided, treat each as a hard refusal — do NOT propose the same (tool, target) pair, and prefer a passive alternative when a step was refused for OOS_NETWORK_REFUSAL or AMENDMENT_IN_FLIGHT.\n")
	return b.String()
}

// strategistUserPrompt assembles the per-call dynamic content.
func strategistUserPrompt(in ProposeInput) string {
	var b strings.Builder
	b.WriteString("engagement_id: ")
	b.WriteString(in.EngagementID)
	b.WriteString("\n\ngoal:\n")
	b.WriteString(in.Goal)
	if len(in.PriorCritiques) > 0 {
		b.WriteString("\n\nprior critiques (do not repeat these refused approaches):\n")
		for _, c := range in.PriorCritiques {
			fmt.Fprintf(&b, "  - %s on %s refused: %s (%s)\n",
				c.Tool, c.Target, c.Reason, c.Check)
		}
	}
	if len(in.PriorFindings) > 0 {
		b.WriteString("\n\nprior findings from executed steps (drive follow-on exploration; do NOT re-run identical (tool, target) pairs already in this list's source steps):\n")
		for _, f := range in.PriorFindings {
			cls := string(f.EvidenceClass)
			if cls == "" {
				cls = "observed"
			}
			title := f.Title
			if title == "" {
				title = f.Kind
			}
			fmt.Fprintf(&b, "  - [%s] %s on %s: %s\n", cls, f.Kind, f.Asset, title)
		}
		b.WriteString("\nIf a finding indicates a specific technology + version (e.g., 'tech_detection: nginx 1.16'), propose follow-on steps that exploit or further validate that finding (e.g., nuclei with nginx-1.x templates against the same asset). If no productive follow-on remains, return an empty steps array.\n")
	}
	b.WriteString("\n\nReturn a JSON object: {\"steps\": [{\"step_id\": \"s1\", \"tool\": \"...\", \"target\": \"...\", \"action\": \"...\", \"params\": {}, \"rationale\": \"...\"}, ...]}\n")
	return b.String()
}

// strategistPlanSchema is the JSON schema the model must conform to.
// rigrun's constrained-decoding layer uses this to enforce shape at
// generation time. Conservative shape: every field required so
// schema validation is deterministic.
func strategistPlanSchema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["steps"],
  "properties": {
    "steps": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["step_id", "tool", "target", "action", "rationale"],
        "properties": {
          "step_id":   {"type": "string"},
          "tool":      {"type": "string"},
          "target":    {"type": "string"},
          "action":    {"type": "string"},
          "params":    {"type": "object"},
          "rationale": {"type": "string"}
        }
      }
    }
  }
}`)
}

// parseStrategistPlan turns the model's JSON content into a Plan.
// Returns a *Plan even when steps array is empty — empty plan
// signals the loop to escalate.
func parseStrategistPlan(content, engagementID string, maxSteps int) (*Plan, error) {
	type modelStep struct {
		StepID    string         `json:"step_id"`
		Tool      string         `json:"tool"`
		Target    string         `json:"target"`
		Action    string         `json:"action"`
		Params    map[string]any `json:"params"`
		Rationale string         `json:"rationale"`
	}
	type modelPlan struct {
		PlanID string      `json:"plan_id,omitempty"`
		Steps  []modelStep `json:"steps"`
	}
	var mp modelPlan
	// Tolerate models that wrap JSON in markdown code fences.
	clean := strings.TrimSpace(content)
	clean = strings.TrimPrefix(clean, "```json")
	clean = strings.TrimPrefix(clean, "```")
	clean = strings.TrimSuffix(clean, "```")
	clean = strings.TrimSpace(clean)

	if err := json.Unmarshal([]byte(clean), &mp); err != nil {
		return nil, fmt.Errorf("unmarshal plan: %w (content: %s)", err, truncateLen(content, 200))
	}
	if len(mp.Steps) > maxSteps {
		mp.Steps = mp.Steps[:maxSteps]
	}
	out := &Plan{
		PlanID:       mp.PlanID,
		EngagementID: engagementID,
	}
	for i, s := range mp.Steps {
		stepID := s.StepID
		if stepID == "" {
			stepID = fmt.Sprintf("s%d", i+1)
		}
		if s.Tool == "" || s.Target == "" {
			return nil, fmt.Errorf("step %d missing tool or target", i)
		}
		if s.Rationale == "" {
			return nil, fmt.Errorf("step %d missing rationale (required for audit)", i)
		}
		out.Steps = append(out.Steps, Step{
			StepID:    stepID,
			Tool:      s.Tool,
			Target:    s.Target,
			Action:    s.Action,
			Params:    s.Params,
			Rationale: s.Rationale,
		})
	}
	return out, nil
}

func truncateLen(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
