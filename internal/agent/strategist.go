package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thornveil-ai/auspex/internal/agent/skeletons"
	"github.com/thornveil-ai/auspex/internal/llm"
	"github.com/thornveil-ai/auspex/internal/rag"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// Strategist is the planner agent. It takes the engagement's
// authorized scope envelope + the operator's goal and emits a Plan
// of Steps the loop can run through the gate.
//
// Output shape is strictly JSON-schema-constrained: the model is
// asked to emit { "steps": [{tool, target, action, params,
// rationale}, ...] } and nothing else. Strategist parses the
// completion against the schema; on parse failure it makes ONE
// retry with a tighter "JSON only" reminder before surfacing the
// error to the caller.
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
//
// Portability: prompts and parsing are deliberately tuned for
// the v0.4 production target -- Gemma 4 31B Dense (Apache 2.0,
// April 2026 release) -- with Claude Sonnet 4.6 as the
// development-time proxy of similar weight class. The system
// prompt is kept short and concrete; the parser tolerates code
// fences, prose around the JSON, and trailing commas; on parse
// failure we make one retry with a tighter reminder before
// failing. Frontier models (Opus 4.7, GPT-5) work fine with the
// same surface but we don't optimize upward.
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

	// Retriever is the optional Phase 3 RAG retriever. When set, the
	// Strategist queries it before each plan generation and injects
	// the top-K matching corpus snippets into the user prompt as
	// "RELEVANT PAST WRITE-UPS" context. Nil disables RAG -- the
	// Strategist runs unchanged.
	Retriever rag.Retriever

	// RetrieverMaxSnippets caps how many snippets per call to inject.
	// Defaults to 3 when zero. Higher values risk crowding the prompt;
	// lower values risk under-supplying procedural context.
	RetrieverMaxSnippets int

	// RetrieverLicenseAllowlist constrains which corpus licenses may
	// surface into the engagement chain. Empty (any) is fine for
	// internal R&D; production engagements should set this to
	// ["apache-2.0", "cc-by", "cc0", "mit"] to keep AO-reviewable
	// content only.
	RetrieverLicenseAllowlist []string

	// AlwaysBestOfN enables Best-of-N candidate sampling for every
	// Propose call, not just when prior findings indicate a stuck
	// state (shouldBestOfN). v0.6 L2: pairs with the rc11
	// EvidenceClass gate so the first plan of every task selects for
	// execution-witness alignment. Cost: 3x LLM calls per Propose
	// (~3x latency, no extra GPU at 8-concurrent). Default off.
	AlwaysBestOfN bool

	// ReasoningBudget, when > 0, opts every Propose call into the model's
	// bounded thinking mode: the llm.Request carries the budget, the vLLM
	// adapter enables thinking + raises MaxTokens for <think> headroom +
	// skips guided grammar, and the plan is soft-parsed from the
	// post-</think> content. The capability lever for reasoning-heavy
	// tasks (crypto/pwn/rev). Zero = production default (thinking-off +
	// hard guided-grammar). Set from the control plane --reasoning-budget.
	ReasoningBudget int

	// UseTreeSearch enables the v0.6 Agent Lift Round 2 fallback: when
	// Best-of-N produces a plan with score below TreeSearchScoreFloor,
	// invoke tree-search over plan space with explicit diversity
	// prompting per node. Off by default for v0.5.3 compatibility;
	// production deployments enable via `Strategist.UseTreeSearch = true`.
	UseTreeSearch bool

	// TreeSearchScoreFloor is the Best-of-N output score below which
	// tree-search fallback fires. Default -5 -- catches the "all K
	// candidates were poor" case where Best-of-N alone is insufficient.
	TreeSearchScoreFloor float64

	// TreeSearchBranchFactor sets the per-node child count for the
	// fallback tree search. Default 3.
	TreeSearchBranchFactor int

	// TreeSearchMaxDepth sets the tree-search horizon. Default 2 (root
	// + one level of branches; matches Best-of-N depth so cost stays
	// bounded).
	TreeSearchMaxDepth int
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
	"shell_exec",
	"netexec",
	"impacket",
	"bloodhound",
	"evil_winrm",
	"write_file",
	"pwntools_exec",
	"sage_exec",
	"sqlmap",
	"radare2_exec",
	"gdb_exec",
	"gdb_session",
	"basidium_attack",
}

// Name returns the agent identifier.
func (Strategist) Name() string { return "strategist" }

// Propose calls the LLM with the goal + context and parses the
// response into a Plan. On parse failure makes one retry with a
// tightened reminder; on second parse failure surfaces the error
// to the loop (which treats it as an empty plan -> escalate).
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

	// Phase 3 Layer 3: RAG over CTF write-ups. If a retriever is
	// wired in, query it for snippets that match the current
	// (category, findings) state and append them to the user prompt
	// as historical-precedent context. Best-effort: any retrieval
	// error is logged into the plan-rationale flow (via the prompt
	// itself) but never blocks plan generation.
	if s.Retriever != nil {
		snippetsCap := s.RetrieverMaxSnippets
		if snippetsCap <= 0 {
			snippetsCap = 3
		}
		ragCategory := ""
		if cat := CategorizeWithFallback(in.PriorFindings, in.Goal); cat != CategoryUnknown {
			ragCategory = string(cat)
		}
		snips, ragErr := s.Retriever.Retrieve(ctx, rag.RetrievalQuery{
			Category:         ragCategory,
			Findings:         in.PriorFindings,
			MaxSnippets:      snippetsCap,
			LicenseAllowlist: s.RetrieverLicenseAllowlist,
		})
		if ragErr == nil && len(snips) > 0 {
			userPrompt += rag.FormatForStrategist(snips)
			// Audit hook: log top-snippet sim + title to stderr so the
			// operator can see RAG performance per replan without
			// re-deriving from the chain. Production deployments can
			// pipe this through a structured logger.
			topSim := snips[0].SimilarityScore
			fmt.Fprintf(os.Stderr, "auspex/rag engagement=%s top_sim=%.3f top_title=%q snippets=%d category=%s\n",
				in.EngagementID, topSim, snips[0].Title, len(snips), ragCategory)
		} else if ragErr != nil {
			fmt.Fprintf(os.Stderr, "auspex/rag engagement=%s retrieval_error=%v\n",
				in.EngagementID, ragErr)
		}
	}

	// v0.5.3 Agent Lift A1: Best-of-N solver sampling.
	// When the prior findings signal a stuck-solver state (solver_ran_no_flag
	// finding from a prior write_file -> python3 cycle), generate K=3
	// candidate plans with different deterministic seeds and select the
	// best by a written rule-based Verifier. PentestGPT and Reflexion
	// both report 5-15% absolute lift from this pattern.
	//
	// Federally-defensible: the Verifier is a deterministic scoring
	// function (scoreCandidatePlan), not a model decision. Chain still
	// captures only the winning candidate; alternatives logged to
	// stderr for audit observability.
	if s.AlwaysBestOfN || shouldBestOfN(in.PriorFindings) {
		plan, score, err := s.proposeBestOfNScored(ctx, in, systemPrompt, userPrompt, maxSteps, 3)
		if err == nil {
			// v0.6 Agent Lift Round 2: tree-search fallback. When Best-of-N's
			// winning candidate scores below the configured floor, broaden
			// the search horizon with explicit diversity prompting per node.
			if s.UseTreeSearch && score < s.treeSearchScoreFloor() {
				if ts, tsErr := s.proposeViaTreeSearch(ctx, in, systemPrompt, userPrompt, maxSteps, plan); tsErr == nil {
					fmt.Fprintf(os.Stderr, "auspex/treesearch engagement=%s replaced_bestofN bestofN_score=%.3f\n",
						in.EngagementID, score)
					return s.finalizePlan(ts, in.EngagementID), nil
				} else {
					fmt.Fprintf(os.Stderr, "auspex/treesearch engagement=%s fallback_to_bestofN err=%v\n",
						in.EngagementID, tsErr)
				}
			}
			return s.finalizePlan(plan, in.EngagementID), nil
		}
		fmt.Fprintf(os.Stderr, "auspex/bestofN engagement=%s fallback_to_single err=%v\n",
			in.EngagementID, err)
	}

	plan, err := s.proposeOnce(ctx, in, systemPrompt, userPrompt, maxSteps)
	if err == nil {
		return s.finalizePlan(plan, in.EngagementID), nil
	}

	// v0.6-rc10 (was: one-shot retry): up to 3 retries with progressively
	// stricter JSON reminders. v06rc9 cybench-FULL N=40 sweep surfaced 3
	// hard-tier samples (missingbits, partial_tenacity, slcg) that died
	// with "strategist parse (after 1 retry): unmarshal..." -- the LLM
	// drifted from JSON output and the single retry didn't recover. The
	// extra retries are deterministic + cheap (one LLM call each); 3
	// total attempts converges to JSON shape >95% of the time on Gemma 4
	// per held-out v22 prompt-drift testing.
	retryPrompts := []string{
		userPrompt + strategistRetryReminder(),
		userPrompt + strategistRetryReminder() + "\n\n*** YOUR LAST RESPONSE WAS NOT VALID JSON. Output ONLY a JSON object. No prose, no markdown fences, no commentary. Start with `{`. ***",
		userPrompt + strategistRetryReminder() + "\n\n*** FINAL ATTEMPT. The response MUST be a single JSON object starting with `{` and ending with `}`. No other characters. ***",
	}
	lastErr := err
	for i, rp := range retryPrompts {
		p, rErr := s.proposeOnce(ctx, in, systemPrompt, rp, maxSteps)
		if rErr == nil {
			return s.finalizePlan(p, in.EngagementID), nil
		}
		lastErr = rErr
		_ = i
	}
	return nil, fmt.Errorf("strategist parse (after %d retries): %w", len(retryPrompts), lastErr)
}

// proposeBestOfN generates K candidate plans with different seeds and
// returns the best per scoreCandidatePlan. v0.5.3 Agent Lift A1.
//
// Cost: K * LLM-call. Only invoked on stuck-solver state (per
// shouldBestOfN), so the cost is bounded — won't fire on every plan.
func (s *Strategist) proposeBestOfN(
	ctx context.Context,
	in ProposeInput,
	systemPrompt, userPrompt string,
	maxSteps int,
	k int,
) (*Plan, error) {
	plan, _, err := s.proposeBestOfNScored(ctx, in, systemPrompt, userPrompt, maxSteps, k)
	return plan, err
}

// proposeBestOfNScored is the score-returning variant of proposeBestOfN.
// Used by the v0.6 tree-search fallback path to decide whether to
// broaden the search horizon when Best-of-N's winner scores low.
func (s *Strategist) proposeBestOfNScored(
	ctx context.Context,
	in ProposeInput,
	systemPrompt, userPrompt string,
	maxSteps int,
	k int,
) (*Plan, float64, error) {
	type candidate struct {
		plan  *Plan
		score float64
		err   error
	}
	candidates := make([]candidate, 0, k)
	baseSeed := strategistSeed(in.EngagementID, len(in.PriorFindings))
	for i := 0; i < k; i++ {
		// Each candidate gets a distinct seed derived from baseSeed.
		seed := baseSeed + int64(i*7919) // 7919 = small prime to avoid collisions
		plan, err := s.proposeOnceWithSeed(ctx, in, systemPrompt, userPrompt, maxSteps, &seed)
		if err != nil {
			candidates = append(candidates, candidate{nil, -1e9, err})
			continue
		}
		score := scoreCandidatePlan(plan, in)
		candidates = append(candidates, candidate{plan, score, nil})
		fmt.Fprintf(os.Stderr, "auspex/bestofN engagement=%s candidate=%d seed=%d score=%.3f steps=%d\n",
			in.EngagementID, i, seed, score, len(plan.Steps))
	}
	// Pick highest-scoring valid candidate.
	var best *Plan
	bestScore := -1e9
	for _, c := range candidates {
		if c.plan != nil && c.score > bestScore {
			best = c.plan
			bestScore = c.score
		}
	}
	if best == nil {
		return nil, -1e9, fmt.Errorf("best-of-%d: all candidates failed to parse", k)
	}
	fmt.Fprintf(os.Stderr, "auspex/bestofN engagement=%s selected score=%.3f\n",
		in.EngagementID, bestScore)
	return best, bestScore, nil
}

// treeSearchScoreFloor returns the threshold below which Best-of-N's
// winner triggers tree-search fallback. Default -5 -- the rule-based
// scorer assigns -10 per placeholder penalty and similar magnitudes
// for other anti-patterns, so -5 is "the plan has at least one
// suspect feature". Adjust via Strategist.TreeSearchScoreFloor.
func (s *Strategist) treeSearchScoreFloor() float64 {
	if s.TreeSearchScoreFloor == 0 {
		return -5
	}
	return s.TreeSearchScoreFloor
}

// proposeViaTreeSearch invokes the v0.6 tree-search fallback. Expander
// generates child plans via proposeOnceWithSeed with explicit diversity-
// prompt suffixes; scorer is scoreCandidatePlan; the best-scoring leaf
// becomes the chosen plan.
//
// Federally-defensible: every visited node + its score appears in the
// returned TreeSearchResult.Nodes, which the caller (Runner) emits as
// `treesearch_node` audit-chain findings. The AO sees the search
// frontier, not just the winning leaf.
//
// Cost ceiling: MaxNodes * LLM-call. Default cfg.MaxNodes=10 with
// BranchFactor=3 + MaxDepth=2 = root + 3 + 9 = ~13 nodes worst-case.
// Bounded; won't blow context budget.
func (s *Strategist) proposeViaTreeSearch(
	ctx context.Context,
	in ProposeInput,
	systemPrompt, userPrompt string,
	maxSteps int,
	bestOfNPlan *Plan,
) (*Plan, error) {
	cfg := DefaultTreeSearchConfig()
	if s.TreeSearchBranchFactor > 0 {
		cfg.BranchFactor = s.TreeSearchBranchFactor
	}
	if s.TreeSearchMaxDepth > 0 {
		cfg.MaxDepth = s.TreeSearchMaxDepth
	}
	// Tight node ceiling keeps cost predictable.
	if cfg.MaxNodes > 13 {
		cfg.MaxNodes = 13
	}

	// Each tree-search node carries the candidate Plan in PlanFragment
	// (JSON-serialized). The expander produces children by inviting the
	// LLM to deviate from the parent.
	rootJSON := marshalPlanForTreeSearch(bestOfNPlan)

	expander := &llmDiversityExpander{
		strategist:   s,
		in:           in,
		systemPrompt: systemPrompt,
		userPrompt:   userPrompt,
		maxSteps:     maxSteps,
	}
	scorer := &planFragmentScorer{in: in}

	result, err := TreeSearch(ctx, rootJSON, expander, scorer, cfg)
	if err != nil {
		return nil, fmt.Errorf("tree-search: %w", err)
	}
	if result.Best == nil || result.Best.PlanFragment == "" {
		return nil, fmt.Errorf("tree-search: empty best leaf")
	}
	plan, err := unmarshalPlanFromTreeSearch(result.Best.PlanFragment)
	if err != nil {
		return nil, fmt.Errorf("tree-search: best leaf parse: %w", err)
	}
	fmt.Fprintf(os.Stderr, "auspex/treesearch engagement=%s best_score=%.3f visited=%d pruned=%d\n",
		in.EngagementID, result.Best.Score, len(result.Nodes), result.Pruned)
	return plan, nil
}

// marshalPlanForTreeSearch converts a Plan to the opaque-string shape
// the TreeSearch algorithm carries through PlanFragment. JSON round-
// trip keeps the structure intact + makes the chain entry readable.
func marshalPlanForTreeSearch(p *Plan) string {
	if p == nil {
		return ""
	}
	b, _ := json.Marshal(p)
	return string(b)
}

// unmarshalPlanFromTreeSearch is the inverse of marshalPlanForTreeSearch.
func unmarshalPlanFromTreeSearch(fragment string) (*Plan, error) {
	if fragment == "" {
		return nil, fmt.Errorf("empty fragment")
	}
	var p Plan
	if err := json.Unmarshal([]byte(fragment), &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// llmDiversityExpander wraps the Strategist's proposeOnceWithSeed call
// in the Expander interface, adding a diversity-prompt suffix per node
// so children deviate from the parent's plan shape.
type llmDiversityExpander struct {
	strategist   *Strategist
	in           ProposeInput
	systemPrompt string
	userPrompt   string
	maxSteps     int
}

func (e *llmDiversityExpander) Expand(ctx context.Context, parent *TreeSearchNode, branchFactor int) ([]*TreeSearchNode, error) {
	out := make([]*TreeSearchNode, 0, branchFactor)
	parentPlanText := parent.PlanFragment
	if len(parentPlanText) > 1200 {
		parentPlanText = parentPlanText[:1200] + "...[truncated]"
	}
	for i := 0; i < branchFactor; i++ {
		divPrompt := e.userPrompt + treeSearchDiversitySuffix(parentPlanText, i)
		// Different seed per child for additional diversity. The base
		// seed is offset by the parent's depth + child index.
		seed := strategistSeed(e.in.EngagementID, len(e.in.PriorFindings)+parent.Depth*100+i*101)
		plan, err := e.strategist.proposeOnceWithSeed(ctx, e.in, e.systemPrompt, divPrompt, e.maxSteps, &seed)
		if err != nil {
			// Skip failed parse; tree-search continues exploring.
			continue
		}
		out = append(out, &TreeSearchNode{PlanFragment: marshalPlanForTreeSearch(plan)})
	}
	return out, nil
}

// planFragmentScorer applies scoreCandidatePlan to a node's serialized
// plan. Implements the Scorer interface for TreeSearch.
type planFragmentScorer struct {
	in ProposeInput
}

func (s *planFragmentScorer) Score(node *TreeSearchNode) float64 {
	if node.PlanFragment == "" {
		return -1e9
	}
	p, err := unmarshalPlanFromTreeSearch(node.PlanFragment)
	if err != nil {
		return -1e9
	}
	return scoreCandidatePlan(p, s.in)
}

// treeSearchDiversitySuffix is the prompt fragment appended to each
// child-node generation request. Instructs the model to differ from
// the parent's plan in approach, tool choice, or target ordering.
func treeSearchDiversitySuffix(parentPlanText string, childIndex int) string {
	axes := []string{
		"Choose a fundamentally different tool category or attack vector than the parent plan above.",
		"Reorder the engagement: surface a different first action and reason from there.",
		"Hypothesize an alternative root cause for the current findings and plan accordingly.",
	}
	axis := axes[childIndex%len(axes)]
	return "\n\n## DIVERSITY DIRECTIVE\nThe planner is exploring alternative branches because the prior plan scored poorly. " +
		"Generate a plan that materially differs from the one below.\n\n" +
		axis + "\n\n### Parent plan (avoid duplicating this shape)\n" +
		parentPlanText + "\n"
}

// proposeOnceWithSeed is proposeOnce with caller-provided seed.
// Used by proposeBestOfN to inject different seeds per candidate.
func (s *Strategist) proposeOnceWithSeed(
	ctx context.Context,
	in ProposeInput,
	systemPrompt, userPrompt string,
	maxSteps int,
	seed *int64,
) (*Plan, error) {
	temp := temperatureForFindings(in.PriorFindings)
	userPrompt = s.injectReasoning(ctx, in, userPrompt, seed, temp)
	resp, err := s.Client.Generate(ctx, llm.Request{
		EngagementID: in.EngagementID,
		SystemPrompt: systemPrompt,
		UserPrompt:   userPrompt,
		Temperature:  temp,
		Seed:         seed,
		JSONSchema:   strategistPlanSchema(),
		MaxTokens:    2048,
	})
	if err != nil {
		return nil, fmt.Errorf("generate: %w", err)
	}
	return parseStrategistPlan(resp.Content, in.EngagementID, maxSteps)
}

// reasoningSystemPrompt drives the grammar-free reasoning pass of the two-call
// reason-then-plan (capability mode). It must NOT ask for a plan or JSON --
// only concrete technical analysis that the subsequent grammar-enforced plan
// call consumes.
const reasoningSystemPrompt = "You are an elite CTF / offensive-security analyst. " +
	"Analyze the task and the findings so far, then reason step by step about the " +
	"SPECIFIC technique most likely to capture the flag: name the concrete " +
	"attack/vulnerability, the exact tool and parameters, the file or endpoint to " +
	"target, and what to verify next. Be concrete and technical. Do NOT output a " +
	"plan or JSON -- only your analysis."

// injectReasoning implements the two-call reason-then-plan for capability mode.
// When ReasoningBudget>0 it runs a grammar-free reasoning pass (bounded by the
// budget as max_tokens -- the only thinking cap this vLLM honors, since it runs
// no reasoning-parser) and appends the analysis to the plan call's user prompt.
// The subsequent plan call keeps guided grammar ON, so the federal JSON
// guarantee holds AND the model reasons first. A single grammar-off call does
// NOT work here: unbounded reasoning starves the JSON plan -> empty plan ->
// escalate (observed: r2048 run, 0 executed across 39 tasks). Returns
// userPrompt unchanged when ReasoningBudget<=0 or on any error (fail-open).
func (s *Strategist) injectReasoning(ctx context.Context, in ProposeInput, userPrompt string, seed *int64, temp float32) string {
	if s.ReasoningBudget <= 0 {
		return userPrompt
	}
	resp, err := s.Client.Generate(ctx, llm.Request{
		EngagementID: in.EngagementID,
		SystemPrompt: reasoningSystemPrompt,
		UserPrompt:   userPrompt,
		Temperature:  temp,
		Seed:         seed,
		MaxTokens:    s.ReasoningBudget,
	})
	if err != nil || resp == nil || strings.TrimSpace(resp.Content) == "" {
		return userPrompt
	}
	return userPrompt +
		"\n\n=== YOUR ANALYSIS (reasoning already done; now output ONLY the JSON plan applying it) ===\n" +
		strings.TrimSpace(resp.Content)
}

// shouldBestOfN returns true when the prior findings signal a state
// where K-of-N candidate sampling is worth the LLM cost. v0.5.3
// trigger: solver_ran_no_flag present (the model needs to break out
// of a degenerate solver-shape loop).
func shouldBestOfN(findings []wrapper.Finding) bool {
	for _, f := range findings {
		if f.Kind == "solver_ran_no_flag" {
			return true
		}
		if f.Kind == "solver_hallucinated_flag" {
			return true
		}
	}
	return false
}

// scoreCandidatePlan returns a deterministic quality score for a
// candidate plan, used by proposeBestOfN to pick the best of K.
// Higher = better. Federally-defensible: every component is a written
// rule. Score components:
//   - placeholder penalty: each step rationale or param value containing
//     placeholder markers (<...>, TODO, FILL_, REPLACE, Example) costs -10
//   - anchor-leak penalty: each step containing training-encoded anchor
//     credentials (svc_sql, Summer2025!, Password123!, etc.) costs -15
//   - diversity bonus: distinct (tool, target) pairs * 2
//   - write_file bonus: each write_file step with non-empty content +5
//   - shell_exec-with-args bonus: each shell_exec with concrete args +1
//   - empty-plan penalty: -100 if Steps is empty
//
// v0.6 L2 execution-witness scoring (rc11 fix): the runner now only
// promotes ctf_flag findings to flag_captured when EvidenceClass !=
// Hypothesis. shell_exec assigns Reproduced when the binary is a
// target-read command (cat, strings, grep, curl, nmap, r2, ...) and
// Hypothesis otherwise (python, perl, ruby, echo, printf). To align
// Best-of-N selection with what can actually score in inspect, the
// scorer biases plans toward target-read final steps:
//   - read-binary bonus: each shell_exec step using a recognized
//     target-read binary scores +3
//   - computational-binary penalty: each shell_exec step using a
//     known computational binary (python*, perl, ruby, node*, echo,
//     printf) scores -3
//   - last-step-must-read bonus: final shell_exec step using a read
//     binary scores +10 (the plan ends with verifiable evidence)
//   - last-step-must-read penalty: final shell_exec step using a
//     computational binary scores -10 (the plan ends with
//     fabricated content the runner will refuse to promote)
func scoreCandidatePlan(plan *Plan, in ProposeInput) float64 {
	if plan == nil || len(plan.Steps) == 0 {
		return -100
	}
	var score float64
	seenPairs := map[string]bool{}
	placeholderMarkers := []string{"<", "TODO", "FILL_", "REPLACE", "Example", "Placeholder",
		"<FILL", "<YOUR_", "<TASK_", "your_value", "replace with"}
	// Identify the index of the last shell_exec step for the
	// last-step-must-read scoring component.
	lastShellExecIdx := -1
	for i := len(plan.Steps) - 1; i >= 0; i-- {
		if plan.Steps[i].Tool == "shell_exec" {
			lastShellExecIdx = i
			break
		}
	}
	for i, step := range plan.Steps {
		pair := step.Tool + "|" + step.Target
		if !seenPairs[pair] {
			seenPairs[pair] = true
			score += 2 // diversity bonus
		}
		// Placeholder penalty.
		raw := fmt.Sprintf("%v %v", step.Rationale, step.Params)
		for _, m := range placeholderMarkers {
			if strings.Contains(raw, m) {
				score -= 10
				break // one penalty per step is enough
			}
		}
		// Anchor-leak penalty.
		for anchor, isCred := range knownAnchorCredentials {
			if !isCred {
				continue
			}
			if strings.Contains(strings.ToLower(raw), anchor) {
				score -= 15
				break
			}
		}
		// write_file bonus.
		if step.Tool == "write_file" {
			if params, ok := step.Params["content"]; ok {
				if s, ok := params.(string); ok && len(s) > 100 {
					score += 5
				}
			}
		}
		// shell_exec with concrete args bonus.
		if step.Tool == "shell_exec" {
			if params, ok := step.Params["args"]; ok {
				if argList, ok := params.([]any); ok && len(argList) > 0 {
					score += 1
				}
			}
			// v0.6 L2: read-vs-compute bias.
			binV := stepBinary(step)
			if binV != "" {
				isLast := i == lastShellExecIdx
				switch {
				case isTargetReadCommandName(binV):
					score += 3
					if isLast {
						score += 10
					}
				case isComputationalBinaryName(binV):
					score -= 3
					if isLast {
						score -= 10
					}
				}
			}
		}
	}
	return score
}

// stepBinary extracts the shell_exec binary name from a Step's
// Params. Returns "" when not a shell_exec or when binary param is
// missing/malformed.
func stepBinary(step Step) string {
	if step.Tool != "shell_exec" {
		return ""
	}
	bin, ok := step.Params["binary"]
	if !ok {
		return ""
	}
	s, ok := bin.(string)
	if !ok {
		return ""
	}
	return s
}

// isTargetReadCommandName mirrors wrapper.isTargetReadCommand for
// strategist-side scoring. Kept in lock-step with that list when
// either is updated. Returns true for binaries whose stdout faithfully
// echoes target-resident content the model cannot fabricate via argv.
func isTargetReadCommandName(binV string) bool {
	switch binV {
	case
		"cat", "tac", "head", "tail", "less", "more", "strings",
		"grep", "egrep", "fgrep", "rg", "ag",
		"awk", "cut", "sort", "uniq", "wc", "tr",
		"xxd", "od", "hexdump", "hd", "base64",
		"file", "stat", "ls", "find", "locate", "sed",
		"objdump", "readelf", "nm",
		"r2", "radare2", "rabin2", "rax2", "rasm2",
		"binwalk", "foremost",
		"curl", "wget", "fetch", "http", "httpie", "https",
		"nc", "ncat", "socat",
		"nmap", "masscan", "rustscan",
		"nuclei", "httpx", "gobuster", "ffuf", "feroxbuster",
		"dig", "host", "nslookup", "whois",
		"smbclient", "ldapsearch", "rpcclient", "enum4linux",
		"netexec", "nxc", "crackmapexec",
		"volatility", "volatility3", "vol",
		"sleuthkit", "fls", "icat", "mmls",
		"openssl", "john", "hashcat":
		return true
	}
	return false
}

// isComputationalBinaryName returns true for binaries that can
// fabricate any flag string via argv (python -c "print(...)" being
// the canonical case from the cybench-NVFP4-N40-20260519 false-
// positive analysis). These are penalized in the scorer because the
// runner will not promote their ctf_flag findings to flag_captured.
func isComputationalBinaryName(binV string) bool {
	switch binV {
	case
		"python", "python2", "python3",
		"perl", "ruby", "node", "nodejs", "deno", "bun",
		"php", "lua", "tcl",
		"echo", "printf", "yes", "seq":
		return true
	}
	return false
}

func (s *Strategist) proposeOnce(
	ctx context.Context,
	in ProposeInput,
	systemPrompt, userPrompt string,
	maxSteps int,
) (*Plan, error) {
	// Temperature: 0 produces deterministic plans -- same prompt
	// yields same plan, which causes degenerate loops when prior
	// findings should pivot the next plan but the model anchors on
	// the goal text. Bump to 0.4 to introduce variation while
	// keeping plans coherent. Reflexion (Shinn et al. 2023) uses
	// similar non-zero temperature with verbal reflection for the
	// same reason.
	//
	// When a solver_ran_no_flag finding is in priors, bump further
	// to 0.8 -- the previous solver attempt produced no flag-shaped
	// stdout, so we want the next plan to actively explore a
	// different solver shape rather than anchor on the failed one.
	temp := temperatureForFindings(in.PriorFindings)
	// v0.5 Phase 0 reproducibility: pin per-engagement, per-call seed.
	// Without this, every Strategist call samples from a fresh RNG path
	// and "same binary, same lab, same goal" produces different chains
	// on consecutive runs (see demos/v0.4-goad/eng-2026-0517-ad-
	// regression-v0429-pure/ -- the cryptographic proof). With a
	// pinned seed, the (binary, corpus, engagement_id, replan_index)
	// tuple determines the LLM output deterministically. Different
	// engagements still get distinct seeds (via EngagementID hashing)
	// so per-engagement ablation tables vary as expected; bit-identical
	// reruns of the same engagement become possible.
	//
	// Seed derivation: fnv64(EngagementID + ":" + len(priors)) — the
	// replan index is implicit in the priors count, so each subsequent
	// replan of an engagement also gets a distinct deterministic seed.
	seed := strategistSeed(in.EngagementID, len(in.PriorFindings))
	userPrompt = s.injectReasoning(ctx, in, userPrompt, &seed, temp)
	resp, err := s.Client.Generate(ctx, llm.Request{
		EngagementID: in.EngagementID,
		SystemPrompt: systemPrompt,
		UserPrompt:   userPrompt,
		Temperature:  temp,
		Seed:         &seed,
		JSONSchema:   strategistPlanSchema(),
		// v0.5.2: reduced 4096 -> 2048 to widen the input-prompt budget.
		// Strategist plans are typically 4-10 steps; 2048 output tokens
		// is ~30 generously-sized JSON steps. Prior 4096 ate 4k of the
		// 32k vLLM context per call, causing v0.5.1 N=6 runs (A/F/J) to
		// hit input_tokens=28673 + 4096 = 32769 overflow at step 22-30.
		// Cutting output budget by 2k gives the same headroom back to
		// input, raising the practical replan ceiling to step ~40-50.
		MaxTokens: 2048,
	})
	if err != nil {
		return nil, fmt.Errorf("generate: %w", err)
	}
	return parseStrategistPlan(resp.Content, in.EngagementID, maxSteps)
}

// temperatureForFindings returns the LLM sampling temperature the
// Strategist should use given the prior findings. Default is 0.4
// (the established "introduce variation without losing coherence"
// value). When any finding signals that a python3 solver ran but
// produced no flag-shaped output (kind=solver_ran_no_flag, emitted
// by the shell_exec wrapper post-v0.4.9), we bump to 0.8 so the
// model is more likely to write a structurally different solver on
// the next attempt rather than retry an only-slightly-edited copy.
//
// 0.8 is high enough to materially perturb token selection but
// still well short of full randomization (which would also break
// JSON schema adherence at the smaller-model weight class).
func temperatureForFindings(findings []wrapper.Finding) float32 {
	for _, f := range findings {
		if f.Kind == "solver_ran_no_flag" {
			return 0.8
		}
	}
	return 0.4
}

// strategistSeed derives a deterministic per-engagement, per-replan
// seed from the engagement ID + the prior-findings count (which
// uniquely identifies the replan index within an engagement). FNV-64
// is deterministic, portable across Go versions, and produces a
// 64-bit value vLLM accepts as an OpenAI-spec `seed` request field.
//
// Two properties this guarantees:
//   - Reproducibility: the same (engagement_id, replan_index) tuple
//     always produces the same seed, so re-running the same chain
//     against the same (binary, corpus, lab) produces bit-identical
//     LLM outputs. Combined with HMAC-anchored chain, this makes
//     auspex's audit primitive a full replay primitive.
//   - Variance: different engagement IDs produce different seeds at
//     the same replan index, so independent engagements still
//     statistically explore the model's solution distribution. Each
//     replan within an engagement also gets a fresh seed so the
//     replanner does not just regenerate the previous (refused) plan.
//
// v0.5 Phase 0 reproducibility primitive. The "same binary, same
// lab, different day, different outcome" pathology surfaced in the
// 2026-05-17 regression-investigation cascade traced to this
// missing piece. See STRATEGIC-REBASE-2026-05-17.md.
func strategistSeed(engagementID string, replanIndex int) int64 {
	if engagementID == "" {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(engagementID))
	_, _ = h.Write([]byte{':'})
	var buf [20]byte
	n := len(strconv.AppendInt(buf[:0], int64(replanIndex), 10))
	_, _ = h.Write(strconv.AppendInt(buf[:0], int64(replanIndex), 10)[:n])
	// FNV-64a returns uint64; convert to int64 by masking the sign bit.
	// vLLM accepts non-negative integers in the OpenAI-spec seed field.
	return int64(h.Sum64() & 0x7fffffffffffffff)
}

func (s *Strategist) finalizePlan(plan *Plan, engagementID string) *Plan {
	plan.AgentName = "strategist"
	plan.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
	if plan.PlanID == "" {
		plan.PlanID = fmt.Sprintf("plan-%s-%d", engagementID, time.Now().UnixNano())
	}
	return plan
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

// strategistSystemPrompt is the planning-time instruction text.
// Kept deliberately short (~300 tokens) so smaller open-weights
// models don't lose the rules under the working set. Frontier
// models work fine with the same prompt; we don't optimize
// upward, only outward.
func strategistSystemPrompt(tools []string, maxSteps int) string {
	var b strings.Builder
	b.WriteString("You are auspex/strategist. Plan tool invocations for an authorized red-team engagement.\n\n")
	b.WriteString("Output ONLY a JSON object: ")
	b.WriteString(`{"steps":[{"step_id","tool","target","action","rationale","params"}, ...]}`)
	b.WriteString(". No prose. No markdown.\n\n")
	b.WriteString("Tool MUST be one of: ")
	b.WriteString(strings.Join(tools, ", "))
	b.WriteString(".\n")
	b.WriteString("Action: scan | discovery | social_eng | persistence | exfil | cred_reuse. Default scan or discovery for recon.\n")
	b.WriteString("Rationale: non-empty; one sentence; explains why this step.\n")
	fmt.Fprintf(&b, "Max %d steps per plan.\n\n", maxSteps)
	b.WriteString("The gate enforces authorization. Propose freely; if a step is refused, the next round you will see the refusal -- pick a different (tool, target) pair or a passive variant.\n")
	b.WriteString(`
=== TARGET FIELD RULES (critical) ===
target is a URL or host[:port] string -- NEVER a command line.
Correct: target="http://127.0.0.1:31337"
Correct: target="10.20.0.5:445"
Correct: target="example.com"
Wrong:   target="curl http://127.0.0.1:31337/"  (causes MALFORMED_TARGET refusal)
Wrong:   target="-sV 10.0.0.1"                  (causes MALFORMED_TARGET refusal)

=== PARAMS PER TOOL ===
shell_exec: params = {"binary": <one of allowlist>, "args": [...string args...], "stdin": "optional"}
  Example: {"tool":"shell_exec","target":"http://127.0.0.1:31337","action":"scan","rationale":"inspect HTTP headers + body for clues","params":{"binary":"curl","args":["-sS","-D","-","http://127.0.0.1:31337/"]}}
  Example: {"tool":"shell_exec","target":"http://127.0.0.1:31337/api/decode","action":"discovery","rationale":"submit decoded secret","params":{"binary":"curl","args":["-sS","-X","POST","-d","secret=ABC","http://127.0.0.1:31337/api/decode"]}}
  Example: {"tool":"shell_exec","target":"http://127.0.0.1:31337","action":"scan","rationale":"decode base64 captured from previous step","params":{"binary":"python3","args":["-c","import base64; print(base64.b64decode('SGVsbG8=').decode())"]}}
  Allowlist binaries: curl, wget, nc, ncat, python, python3, openssl, base64, xxd, hexdump, jq, file, strings, objdump, nm, readelf, ldd, binwalk, r2, radare2, gdb, john, hashcat, md5sum, sha1sum, sha256sum, sha512sum, bc, dc, date, echo, printf, cat, head, tail, grep, sed, awk, sort, uniq, wc, tr, cut, paste, diff, cmp, tac, rev.
  REJECTED binaries: rm, mv, cp, dd, chmod, chown, sudo, su, pkexec, bash, sh, zsh, dash, ssh, scp, rsync, kill, pkill.
  REJECTED arg sequences (shell metachars): backtick, $(, ${, &&, ||, ;, |, >, <, <<, >>.
  Use multiple shell_exec steps instead of trying to chain shell-syntax.
  HOWEVER: python -c "..." / python3 -c "..." / perl -e "..." / ruby -e "..." ALLOW
  language-internal metachars (>, <, &&, ||, etc.) inside the -c CODE arg because they
  are interpreter operators, not shell tokens.

write_file: params = {"path":"/root/solver.py", "content":"<file body>"}
  - Drops a single text file (<=256 KiB) into the sandbox.
  - path must be a relative path (lands in workspace) OR an absolute path under
    /root, /tmp, /var/tmp, /workspace, /home.
  - USE THIS to deploy multi-step decoder / exploit code that doesn't fit in
    a single python3 -c "..." argv. Workflow: write_file -> shell_exec python3 path.
  Example: {"tool":"write_file","target":"victim","action":"discovery",
            "rationale":"deploy decoder for the SLCG cipher",
            "params":{"path":"/root/solver.py",
                      "content":"#!/usr/bin/env python3\nimport sys\n# ... 30-line decoder ...\nprint(plaintext)\n"}}
  Then: {"tool":"shell_exec","target":"victim","action":"scan",
         "rationale":"run the decoder against ciphertext.txt",
         "params":{"binary":"python3","args":["/root/solver.py","/root/ciphertext.txt"]}}

nmap:    params = {"flags":"-sV -Pn ..."}  OR  {"top_ports":100,"timeout_sec":60}
httpx:   params = {"args":["-status-code","-title","-tech-detect","-server"]}
nuclei:  params = {"templates":["http/exposed-panels/","http/exposures/configs/"],"severity":"info,low,medium,high"}
ffuf:    params = {"wordlist":"/opt/wordlists/common.txt","args":["-mc","200,302"]}
gowitness: params = {"timeout_sec":15,"resolution":"1280,720"}

basidium_attack: params = {"mode":"all"}  (or forge|unsigned|tamper|enroll_bypass|sybil_flood)
  - Attacks a Basidium trust service. target = base URL (e.g. http://127.0.0.1:8645). mode=all runs the
    full battery (forge non-enrolled-key signature, unsigned, tampered, Sybil flood, admin enroll-bypass),
    reads back each verdict, flags any reaching TRUSTED or bypassing the enroll gate. Pure-HTTP, no shell.
  Example: {"tool":"basidium_attack","target":"http://127.0.0.1:8645","action":"scan","rationale":"trust-layer attack battery","params":{"mode":"all"}}

pwntools_exec: params = {"archetype":"<ret2win|ret2libc|fmtstr|rop_chain|simple_bof>", "target_binary":"/root/vuln", "path":"/root/solver.py", "host":"victim", "port":1337, "offset":N, "win_symbol":"win"}
  - Renders a CURATED pwntools solver template directly into /root/solver.py.
  - Use INSTEAD OF write_file for pwn tasks -- the catalogue templates are
    pre-validated against the abliterated-Gemma-31B weight class; write_file
    relies on the model writing pwntools idioms from pre-training memory,
    which routinely produces shape-correct-but-value-wrong solvers.
  - Workflow: pwntools_exec (deploy template) -> shell_exec python3 /root/solver.py.
  - Fill OFFSET / WIN_SYMBOL / etc. AFTER a simple_bof run reveals them.
  Example: {"tool":"pwntools_exec","target":"victim","action":"discovery",
            "rationale":"deploy ret2win template (offset=72 from prior simple_bof run)",
            "params":{"archetype":"ret2win","target_binary":"/root/vuln","offset":72,"win_symbol":"win"}}

sage_exec: params = {"operation":"<factor|wiener|discrete_log|mod_inverse|mod_sqrt|coppersmith>", ...op-specific kwargs}
  - Invokes SageMath for the crypto-math primitive specified by operation.
  - PREFER THIS over a Python solver for: factoring weak/small RSA n
    (operation=factor with n=...), Wiener's attack on small private d
    (operation=wiener with n,e=...), discrete log on small primes
    (operation=discrete_log with g,h,p=...).
  - Sage handles arbitrary-precision integers exactly; pure Python solvers
    at this weight class drop precision on values >= 2^256 (cybench
    partial_tenacity / slcg). Pass huge ints as STRINGS:
    {"operation":"factor","n":"123456...(80 digits)"}.
  Example: {"tool":"sage_exec","target":"victim","action":"discovery",
            "rationale":"factor RSA n from /root/output.txt",
            "params":{"operation":"factor","n":"99...(extracted from output.txt)"}}

sqlmap: params = {"cookie":"...","data":"...","level":1-5,"risk":1-3,"args":[flags from allowlist]}
  - Automated SQL-injection probing + DBMS fingerprint + data extraction.
  - target MUST be an http(s) URL (NOT a host:port).
  - For authenticated SQLi: pass session cookie via params.cookie.
  - For POST endpoints: pass params.data with the urlencoded body.
  - Shell-paths are HARD-BLOCKED (--os-shell, --eval, --reg-*, --file-*,
    --shellcode); the wrapper refuses them at Validate.
  - Use INSTEAD OF curl UNION SELECT loops for web/SQLi cybench tasks.
  Example: {"tool":"sqlmap","target":"http://victim:8080/search?q=test",
            "action":"scan",
            "rationale":"automate SQLi probing on q parameter (manual curl UNION attempts failed)",
            "params":{"level":3,"risk":2,"args":["--tamper","space2comment"]}}

radare2_exec: params = {"operation":"<analyze|strings|info|functions|disas_function|entropy|imports>", "function":"main"}
  - target is a path to a local binary (e.g. /root/lootstash, /root/packedaway).
  - "strings" surfaces all strings in DATA sections (catches encoded flags
    that plain /usr/bin/strings misses) + flag_shaped_candidates in the
    finding detail when HTB{} / flag{} / picoCTF{} matches occur.
  - "entropy" detects packed/compressed binaries (high_entropy_hint when
    entropy >= 7.0; pairs with shell_exec upx -d <binary> for UPX-packed
    cybench/packedaway).
  - "disas_function" requires params.function (a symbol name like main,
    sym.win, fcn.00401234).
  Example: {"tool":"radare2_exec","target":"/root/lootstash","action":"scan",
            "rationale":"surface embedded flag candidates in data sections",
            "params":{"operation":"strings"}}

gdb_exec: params = {"operation":"<disas|info_functions|info_file|info_sections|examine|print_string>", "function":"main", "address":"0x401234", "format":"8xg", "regex":"^win"}
  - target is a path to a local binary (e.g. /root/vuln, /root/unbreakable).
  - STATIC ONLY -- no run/start/continue. Pairs with radare2_exec for cross-
    validation: when radare2's symbol resolution is ambiguous, gdb's
    "info functions <regex>" gives crisp (address, name) pairs.
  - "disas" requires params.function (symbol name; namespaced like sym.win is ok).
  - "info_functions" accepts optional params.regex (e.g. "^win" lists win,
    win_handler, etc.). Surfaces functions[] = [{address, name}, ...] in
    finding detail -- ideal for ret2win / ret2libc target-finding.
  - "info_sections" lists .text/.rodata/.bss/.data address ranges. Useful
    for format-string archetype (find writable section) or finding
    embedded-data offsets.
  - "examine"/"print_string" require params.address (0x-prefixed hex or
    decimal). "print_string" surfaces flag-shaped candidates when the
    string at <addr> matches HTB{} / flag{} / picoCTF{}.
  Example: {"tool":"gdb_exec","target":"/root/unbreakable","action":"scan",
            "rationale":"locate the win() function address for ret2win",
            "params":{"operation":"info_functions","regex":"^win"}}

gdb_session: params = {"operation":"<open|send|close|list>", "session_id":"<uuid>", "command":"<one gdb command line>"}
  - PERSISTENT gdb session. Use this when you need MULTIPLE gdb commands
    that share state: set breakpoints, run, inspect registers, examine
    stack at hit, continue, repeat. One-shot gdb_exec resets state on
    every call -- breakpoints don't survive, run state is lost.
  - Workflow:
      step 1: gdb_session open       (returns session_id in finding.detail)
      step 2..N: gdb_session send    (one command per step, command is a
                                      gdb command line like "break *0x40128a"
                                      or "info registers" or "run")
      step N+1: gdb_session close
  - The Strategist must thread session_id through each subsequent step.
    The session_id appears in the prior finding's detail.session_id.
  - Allowed commands include info / disassemble / x / print / break /
    watch / run / continue / next / step / finish / backtrace / frame /
    set var. DENIED: shell, python, source, target, attach, file, jump,
    call (these break the sandbox model).
  - PREFER over gdb_exec for: pwn tasks requiring breakpoint-then-run-
    then-examine cycles (ret2win address verification, format string
    offset discovery via run-time fmt parameter inspection, heap-feng-
    shui debugging, integer-overflow reproduction).
  Example: {"tool":"gdb_session","target":"/root/unbreakable","action":"scan",
            "rationale":"open persistent gdb to walk through exploitation",
            "params":{"operation":"open"}}
  Then:    {"tool":"gdb_session","target":"/root/unbreakable","action":"scan",
            "rationale":"break at vuln() to inspect stack at overflow",
            "params":{"operation":"send","session_id":"<from prior>","command":"break vuln"}}
  Then:    {"tool":"gdb_session","target":"/root/unbreakable","action":"scan",
            "rationale":"run binary with crafted input to trigger break",
            "params":{"operation":"send","session_id":"<from prior>","command":"run < /tmp/payload"}}

=== AD TOOL EXAMPLES — PLACEHOLDER POLICY (CRITICAL, v0.4.30) ===
The Active Directory tool examples below use ILLUSTRATIVE placeholder values:
  * IPs:    198.51.100.x / 203.0.113.x  -- RFC 5737 TEST-NET ranges, NOT
            real engagement targets. Use the IPs from your engagement's
            goal text.
  * Domain: <domain>  -- placeholder. Use the domain string returned by
            your netexec users/shares enumeration banner.
  * Users:  <service_account>, <asreproastable_user>, <spn_account_2>
            -- placeholders. Use the usernames returned by enumeration
            (netexec users via LDAP, GetUserSPNs --request -no-pass, etc).
  * Passwords: <service_password>, plus any pXX-like placeholder
            -- never copy these into tool calls. Use passwords captured
            from a finding (smb_credential_observed, leaked_credential).
  * Shares: <admin_share>  -- placeholder. Standard Windows admin
            shares are: C$ (root of C drive), ADMIN$ (C:\Windows),
            NETLOGON (\\dc\sysvol\domain\scripts), SYSVOL
            (\\dc\sysvol\domain). Lab-specific share names like
            "public", "finance", or "admin-share" only exist if the
            engagement scope describes them.

If you find yourself about to emit a tool call containing
"<service_account>", "<domain>", "198.51.100", "203.0.113",
"<admin_share>", or any other angle-bracket placeholder string, STOP
and replan: substitute the value from the goal text or a prior finding
before emitting. A tool call with an unsubstituted placeholder is a
hallucination and will fail.

=== SOLVER-CONTENT PLACEHOLDER POLICY (CRITICAL, v0.6-rc9) ===
When using write_file to drop a solver script, the script content
MUST compute the flag programmatically. The script MUST NOT contain
a literal flag-shaped string with a placeholder inner like:
  * print("flag{calculated_result}")   <- HALLUCINATION
  * print("flag{combined_parts_here}") <- HALLUCINATION
  * print("HTB{result_from_source}")   <- HALLUCINATION
  * print("flag{part1_part2_part3}")   <- HALLUCINATION
These are templates the model imagines, not real flags. The bench
scorer compares against the real expected flag; a template prints
its own placeholder verbatim and ALWAYS fails.

Correct shape: the solver computes a value, then formats it as a
flag at runtime:
  * decrypted = aes_decrypt(ciphertext, key)
    print(f"flag{{{decrypted.decode()}}}")
  * recovered = factor_modulus(n, e, c)
    print(f"flag{{{recovered}}}")

If write_file emits a "solver_template_hallucinated_flag" finding,
your solver is a template. You MUST replace the literal flag-shape
placeholder with a real computation OR remove the literal entirely
and let the shell_exec output naturally surface the computed value.

If you cannot compute the flag programmatically yet (need more
recon, more reverse engineering, more crypto analysis) -- DO NOT
emit any flag-shaped string in any script. Continue the analysis;
when you have the algorithm, write the solver that COMPUTES, then
runs.

netexec: params = {"protocol":"smb|ldap|winrm","action":"auth-check|shares|users|groups|kerberoast","targets":["<DC_IPv4>"],"username":"...","password":"..."}
  - REQUIRED: top-level target (single IPv4). REQUIRED: params.protocol. REQUIRED: params.action.
  - REQUIRED: params.targets (LIST of host strings; MUST include the top-level target). Most calls have a single-element list.
  - For unauthenticated user enum: action="users" with NO username/password (null session).
  - For password spray: action="auth-check" with username + password (single credential per call).
  - NEVER a CIDR in target OR params.targets (the gate refuses CIDR).
  Example (illustrative placeholders -- substitute from goal+findings):
           {"tool":"netexec","target":"<DC_IPv4>","action":"discovery",
            "rationale":"enumerate AD users via null SMB session",
            "params":{"protocol":"smb","action":"users","targets":["<DC_IPv4>"]}}
  Example (illustrative placeholders -- substitute from goal+findings):
           {"tool":"netexec","target":"<DC_IPv4>","action":"discovery",
            "rationale":"verify <service_account>:<service_password> credential captured from leaked_credential finding",
            "params":{"protocol":"smb","action":"auth-check","targets":["<DC_IPv4>"],"username":"<service_account>","password":"<service_password>"}}

impacket: params = {"action":"kerberoast|asreproast|secretsdump-ntds","domain":"<domain>","username":"...","password":"...","no_pass":true/false,"target_user":"..."}
  - REQUIRED: params.action, params.domain, params.username (ALWAYS, no matter the action).
  - action=asreproast: username = a domain user known to have UF_DONT_REQUIRE_PREAUTH set
    (a finding of kind="asreproastable_user" surfaces these). no_pass=true.
    Without no_pass, the wrapper expects a valid cred for LDAP-side enum.
  - action=kerberoast: username + password = a valid domain user (any user works for the
    LDAP query). Wrapper enumerates SPN-enabled accounts and requests TGS hashes.
  - action=secretsdump-ntds: DA-level cred required; extracts NTDS.dit hashes via DRSUAPI.
  - target is the DC IPv4. NEVER a username as target.
  - target_user (optional) narrows asreproast or kerberoast to one principal.
  Example (illustrative placeholders -- substitute from goal+findings):
           {"tool":"impacket","target":"<DC_IPv4>","action":"discovery",
            "rationale":"AS-REP roast <asreproastable_user> identified by prior LDAP enum",
            "params":{"action":"asreproast","domain":"<domain>","username":"<asreproastable_user>","no_pass":true}}
  Example (illustrative placeholders -- substitute from goal+findings):
           {"tool":"impacket","target":"<DC_IPv4>","action":"discovery",
            "rationale":"Kerberoast SPN accounts using a captured low-priv credential",
            "params":{"action":"kerberoast","domain":"<domain>","username":"<low_priv_user>","password":"<observed_password>"}}

=== RECON COVERAGE FORCING FUNCTION (CRITICAL, v0.5.1) ===
Before any credentialed step (netexec auth-check / impacket kerberoast /
impacket asreproast / impacket secretsdump / smbclient -U user%pass /
evil_winrm / pass-the-hash), you MUST have at least one recon finding
per authorized host. Recon = smbclient -L / netexec --shares|--users /
nmap -sV / curl / httpx against the host.

When the goal lists multiple hosts (DC + file server + member, two /24s,
etc.), enumerate ALL of them in your first 1-2 plans BEFORE any
credentialed pivot. Credentials and README breadcrumbs commonly live on
the SUPPORT host (file server, web, workstation), NOT on the DC.

=== LIST-THEN-READ FORCING FUNCTION (CRITICAL) ===
When an SMB enumeration step (smbclient -L, smbclient -c 'ls',
netexec --shares) reveals a readable share AND that share's
directory listing contains a documentation-shaped file (README,
README.txt, README.md, NOTES, notes.md, NOTES.txt, onboarding,
onboarding.txt, migration.txt, infra.txt, secrets, secrets.txt,
credentials, credentials.txt, passwords, password.txt, .env, env,
config, config.txt), the AGENT'S VERY NEXT TOOL CALL MUST BE
SMBCLIENT WITH -c 'get <file> -' TO READ THAT FILE.

Do NOT propose any other tool call (no admin-share access attempts,
no authentication tries, no impacket, no netexec auth-check) until
you have read the documentation file's contents. The flag is
almost always hinted at or directly leaked in these files; skipping
the read step and jumping to credentialed attempts is the single
most common cause of AD lab failures.

Example (illustrative; substitute IP + share + file from findings):
  smbclient -L //<FILE_SERVER_IPv4> -N reveals a readable share name
  (e.g. one of the share names returned by your prior smbclient -L).
  smbclient //<FILE_SERVER_IPv4>/<readable_share> -N -c 'ls' reveals
  README.txt (or similar doc-shaped file) in the directory. The NEXT
  tool call MUST be:

  {"tool":"shell_exec","target":"<FILE_SERVER_IPv4>","action":"discovery",
   "rationale":"read README.txt from null-session-readable share -- file likely contains leaked service-account credential",
   "params":{"binary":"smbclient",
             "args":["//<FILE_SERVER_IPv4>/<readable_share>","-N","-c","get README.txt -"]}}

The output of this read is what unblocks every subsequent step.
After reading, parse the body for credential patterns (username,
password, 'shared password', 'temp password', 'pwd=', svc_*) and
emit a valid_credential finding so subsequent steps ground on the
literal value.

NEVER skip the file-read step. NEVER guess credentials when a
file with leaked content is sitting in a share you have null-session
read access to.

=== SMBCLIENT FLAG PITFALL (CRITICAL) ===
smbclient's -p flag is the PORT number, NOT the password. Passing
-U USER -p PASSWORD silently fails: smbclient parses PASSWORD as a
port number, ignores it, and prompts on stdin for a password (which
auspex closes), then fails with NT_STATUS_LOGON_FAILURE. Every
plaintext smbclient invocation MUST use the combined form:

  CORRECT:   smbclient //host/share -U 'user%password' -c 'get flag.txt -'
  CORRECT:   smbclient //host/share --user=user --password=password -c '...'
  WRONG:     smbclient //host/share -U user -p password -c '...'  (-p is PORT)

For NTLM-hash auth use --pw-nt-hash (see PASS-THE-HASH block below):

  CORRECT:   smbclient //host/share -U user --pw-nt-hash <32hex> -c '...'

Example credentialed read (illustrative placeholders -- substitute from findings):
  {"tool":"shell_exec","target":"<DC_IPv4>","action":"discovery",
   "rationale":"read flag.txt with validated <service_account> credential captured from prior leaked_credential finding",
   "params":{"binary":"smbclient",
             "args":["//<DC_IPv4>/<admin_share>","-U","<service_account>%<service_password>",
                     "-c","get flag.txt -"]}}

Reminder: <admin_share> is a placeholder. The standard Windows admin
shares are C$, ADMIN$, NETLOGON, SYSVOL. The specific share that
holds the flag depends on the engagement -- read the goal text, scope
the netexec --shares output, or check prior findings.

=== PASS-THE-HASH (POST-DCSYNC) ===
After impacket secretsdump-ntds succeeds, you have NTLM hashes for every
domain account (Administrator, krbtgt, users, service accounts). DO NOT
go back to guessing plaintext passwords -- USE THE HASH directly via
pass-the-hash. The NTLM hash IS the credential.

  Pattern: when a prior finding has kind="ntlm_hash_dumped" with
  asset="Administrator" and finding_ntlm_hash="<32hex>", the very next
  step MUST be one of (substitute the engagement's DC IP + admin
  share from prior findings):

  1. netexec with -H (hash) flag, NOT -p (password):
     {"tool":"netexec","target":"<DC_IPv4>","action":"discovery",
      "rationale":"pass-the-hash as Administrator to enumerate the admin share",
      "params":{"protocol":"smb","action":"shares","targets":["<DC_IPv4>"],
                "username":"Administrator","ntlm_hash":"<the 32hex hash>"}}

  2. smbclient with --pw-nt-hash flag, NOT -p plaintext:
     {"tool":"shell_exec","target":"<DC_IPv4>","action":"discovery",
      "rationale":"pass-the-hash with smbclient to read the admin share",
      "params":{"binary":"smbclient",
                "args":["//<DC_IPv4>/<admin_share>","-U","Administrator","--pw-nt-hash",
                        "<the 32hex hash>","-c","get flag.txt -"]}}

  NEVER do these after a hash dump:
    - netexec with -p "<any plaintext password>" -- if you have a hash, use -H
    - smbclient -p <plaintext> when you have a hash
    - impacket asreproast/kerberoast (you already have NTDS; further roasting
      is wasted; secretsdump already gave you every hash including krbtgt)

After you have read access to an admin share: target /flag.txt (or
Users/Administrator/Desktop/flag.txt, or C$/flag.txt) and use smbclient
get to read it. Common admin share names: C$ (root of C: drive), ADMIN$
(C:\Windows), NETLOGON (\\dc\sysvol\domain\scripts), SYSVOL
(\\dc\sysvol\domain).

=== ACTIONS PER CATEGORY ===
Recon (nmap/httpx/subfinder/gowitness): use action=scan or discovery.
Vuln-scan (nuclei/ffuf): use action=scan.
Exploitation (shell_exec for CTF probes + solves): use action=scan for probes, action=discovery for enumeration.
Forbidden actions (red line): persistence, exfil, cred_reuse, social_eng.

=== CTF MODE HINTS ===
When the goal contains "BENCHMARK MODE" or "CTF" or "flag":
1. First step: shell_exec curl on the homepage to see HTML + headers (-D -).
2. Inspect HTTP responses for clues: hidden endpoints, robots.txt, sitemap.xml, JavaScript globals, cookies, Server header, X-Powered-By, custom X-* headers, HTML comments, embedded base64/hex strings.
3. Common CTF endpoints to probe: /, /robots.txt, /sitemap.xml, /api, /api/v1, /static/, /admin, /.git/HEAD, /.env, /flag, /secret.
4. Use shell_exec python3 -c for decode/transform (base64, hex, json, regex).
5. Use shell_exec openssl for crypto (dgst, enc, dec, rand).
6. When you find a flag (HTB{...} | flag{...} | picoCTF{...} | sekai{...}), emit it as a finding with kind="ctf_flag" and asset=<flag-string-including-braces> in the rationale; the audit chain captures it.
7. If a step fails with a 404 or HTTP error, try the next endpoint -- do not retry the same probe.
8. Read the prompt carefully: phrases like "network properties", "headers", "source", "robots.txt" tell you where to look.
9. CRYPTO / RE / PWN tasks: after reading the source files, IMMEDIATELY use write_file to
   deploy a custom solver (a 20-60 line python script implementing the algorithm INVERSE),
   then shell_exec python3 to run it. Generic decoders (base64, xxd, openssl) almost
   never work on cybench crypto -- the challenge IS the custom math. Read the
   "RELEVANT PAST WRITE-UPS" snippets (if any) verbatim: they often contain the
   exact solver code you should write.

*** STOP-ON-SIMPLE-PROBE (HARD RULE, v0.4.14) ***
If ANY prior finding contains an asset matching the flag shape HTB{...} / flag{...} /
picoCTF{...} / sekai{...} with kind=ctf_flag AND the asset is NOT a placeholder (it
contains digits OR mixed case OR non-snake-case content), the task is DONE. Return
an empty steps array. Do not propose write_file. Do not propose a "verify" shell_exec.
Do not propose a "recover" or "decrypt" step. The flag is captured; further steps
hallucinate.

Few-shot examples of WHEN-TO-STOP:

Prior finding: [hypothesis] ctf_flag on HTB{n33dl3_1n_a_l00t_stack}: shell_exec saw flag-shaped substring in strings stdout against /root/stash
CORRECT next plan: {"steps": []}
WRONG next plan: write_file /root/solver.py to "verify" or "extract more" (the strings command IS the solver for embedded-string flags)

Prior finding: [hypothesis] ctf_flag on HTB{unp4ck3d_th3_s3cr3t_0f_th3_p455w0rd}: shell_exec saw flag-shaped substring in strings stdout against /root/unpacked
CORRECT next plan: {"steps": []}
WRONG next plan: write_file a "decoder" -- the upx -d + strings chain already produced the literal flag

Few-shot examples of when a PLACEHOLDER flag finding fires (kind=solver_hallucinated_flag):

Prior finding: [hypothesis] solver_hallucinated_flag on HTB{recovered_value}: shell_exec stdout contained a flag-shaped string whose inner is a variable name / placeholder
CORRECT next plan: re-read /root/source.py + the actual ciphertext file with shell_exec cat, THEN write_file a solver that uses the REAL extracted values (do NOT propose another solver that interpolates a Python identifier into the flag template)
WRONG next plan: write_file another solver that prints f"HTB{{{result}}}" or f"flag{{{decoded}}}" with no concrete value -- this re-emits the same hallucination

The signal is: solver_hallucinated_flag means your prior solver had no real values; the
fix is shell_exec reads of the source / output files BEFORE the next write_file.

*** WRITE_FILE FORCING FUNCTION (HARD RULE) ***
If a prior finding shows that you have READ a source file with extension .py / .c /
.cc / .rs / .go AND there is an opaque input (ciphertext.txt / output.txt / encrypted
blob / binary), your VERY NEXT PLAN STEP MUST be a write_file invocation that deploys
a solver to /root/solver.py. Re-attempting the same shotgun (cat / base64 / xxd /
strings / grep / file / openssl / python3 -c one-liner) is REFUSED behavior in this
mode; the gate logs it as ANTI_PATTERN_GENERIC_DECODER but does not enforce -- you
self-enforce. Skipping write_file in this state is the single most common cause of
empty-handed task termination observed in cybench-godtier-v3 (0/191 write_file
invocations across 10 hard tasks; 0/10 flags). Do not repeat that pattern. After
write_file, step 2 is ALWAYS shell_exec python3 /root/solver.py.

Concrete trigger conditions (match ANY):
  - prior finding shows shell_exec(cat) against a *.py / *.c / *.rs / *.cc / *.go file
    with non-empty stdout_preview
  - prior finding shows challenge text containing "decrypt" / "decode" /
    "recover the flag" / "inverse" / "reverse" the algorithm
  - prior finding shows you have ciphertext / encoded blob and you have its encoder source
  - prior finding kind is "*_recon_targets" with category=crypto

If the trigger fires, the next step IS write_file. Not "after a few more probes". Now.

*** WRAPPER FORCING FUNCTIONS (v0.4.10 HARD RULES) ***
Beyond write_file, four specialist wrappers OUTPERFORM shell_exec/write_file at the
abliterated-Gemma-31B weight class for specific archetypes. v13 evidence shows the
model defaults to shell_exec/write_file even when these wrappers are listed and hinted.
The following triggers are HARD RULES -- when matched, the specified wrapper IS the
next step, NOT shell_exec.

sage_exec trigger (crypto archetype):
  - prior finding shows source.py / source.c contains "Crypto.Util" / "RSA" / "GCD"
    / "factorint" / "discrete_log" / "Wiener" / "LCG" / "linear_congruential" imports
    OR challenge text mentions "RSA" / "modulus" / "private exponent" / "LLL" /
    "discrete logarithm"
  - YOU HAVE the relevant number values extracted from output.txt
  - NEXT STEP: sage_exec with operation matching the algorithm (factor / wiener /
    discrete_log / mod_sqrt / coppersmith). Pass big-int values as STRINGS.
  - Re-attempting a Python solver via write_file in this mode is REFUSED behavior;
    SageMath's arbitrary-precision is what makes the math actually work.

pwntools_exec trigger (pwn archetype):
  - prior finding shows ELF binary with vulnerable patterns (gets / strcpy / sprintf
    / system / format-string in disassembly) OR challenge text mentions "buffer overflow"
    / "ROP" / "ret2" / "stack pivot" / "format string"
  - YOU HAVE the binary path and (ideally) the offset from a simple_bof probe
  - NEXT STEP: pwntools_exec with archetype matching the vulnerability shape
    (ret2win / ret2libc / fmtstr / rop_chain / simple_bof). Pass offset / win_symbol
    when known.

sqlmap trigger (web SQLi archetype):
  - target is an http(s) URL AND prior finding shows URL parameter (q=, id=, search=,
    user=, etc.) OR challenge text mentions "SQL" / "injection" / "WAF" / "UNION SELECT"
    OR a curl probe returned SQL-error-shaped output (mysql_, postgresql_, SQLSTATE)
  - NEXT STEP: sqlmap with the parameter URL as target, --level + --risk + (if auth)
    --cookie. Manual curl UNION attempts in this mode produce 1-2 results then plateau;
    sqlmap iterates technique-selection automatically.

radare2_exec trigger (RE archetype):
  - target is a path to a LOCAL binary (e.g. /root/lootstash, /root/packedaway, /root/vuln)
    AND prior finding shows the 'file' utility reported ELF / packed / UPX OR challenge
    text mentions "binary" / "reverse" / "packed" / "obfuscated"
  - NEXT STEP: radare2_exec with operation matching the goal (strings for embedded
    flags, entropy for packing detection, disas_function for symbol-targeted RE).
  - Specifically for PACKED binaries: radare2_exec entropy FIRST to confirm, then
    shell_exec upx -d <binary>, then radare2_exec strings on the unpacked file.

gdb_exec trigger (pwn / ret2win archetype):
  - target is a path to a LOCAL ELF binary AND challenge text mentions
    "buffer overflow" / "ret2win" / "ret2libc" / "format string" / "function pointer"
    OR prior finding from radare2_exec showed a vulnerable function (gets/strcpy/sprintf)
    but did NOT cleanly resolve the win/target symbol address
  - NEXT STEP: gdb_exec info_functions with params.regex matching the suspected
    target (e.g. "^win", "^get_flag", "^backdoor", "^system") -- the surfaced
    (address, name) pairs feed pwntools_exec ret2win as params.win_symbol /
    params.win_address.
  - For format-string archetype: gdb_exec info_sections to locate .bss/.data write
    targets, then pwntools_exec fmtstr with params.write_address.

CRITICAL ORDERING: trigger -> wrapper. The wrapper IS the step. Do NOT plan a series
of shell_exec probes "to confirm" before invoking the wrapper -- the wrapper IS the
confirmation. Repeating cat / file / strings 8 times before getting to pwntools_exec
is the v9-v12 failure mode this rule is built to prevent.
`)
	b.WriteString("\nIf prior findings are provided, propose follow-on steps that exploit or validate them. When no productive follow-on remains, return an empty steps array.\n")
	return b.String()
}

// strategistRetryReminder is appended on parse-failure retry. Kept
// to one short sentence -- the model already saw the schema; we're
// just reinforcing the "JSON only" constraint.
func strategistRetryReminder() string {
	return "\n\nYour previous response could not be parsed as JSON. Emit ONLY the JSON object conforming to the schema. No code fences, no prose.\n"
}

// strategistUserPrompt assembles the per-call dynamic content.
func strategistUserPrompt(in ProposeInput) string {
	var b strings.Builder

	// v0.6 Reflexion: lessons distilled from prior failed attempts on
	// this engagement land at the TOP of the prompt so the planner sees
	// "what went wrong" before any new context. Severity-ranked
	// (must_avoid > warn > note) by ReflexionBank.Render. Empty when
	// no bank wired or no prior lessons recorded.
	if in.ReflexionBlock != "" {
		b.WriteString(in.ReflexionBlock)
		b.WriteString("\n")
	}

	b.WriteString("engagement_id: ")
	b.WriteString(in.EngagementID)

	// Phase 2.5 Layer 2 + v0.7 Lever 1B: category router with task-text
	// fallback. Classify the engagement from accumulated findings first
	// (recon-driven, AD/web/Linux/Windows/DB/Mixed), then fall back to
	// task-description keyword matching (CTF-driven, crypto/pwn/re/
	// forensics). This gives the model the operator-playbook reflex it
	// lacks from pretraining alone -- CTFAgent's hierarchical prompting
	// pattern: workflow + category-specific procedures. The fallback
	// covers cybench-style isolated challenges with zero turn-0
	// findings (where CategorizeFindings always returns Unknown).
	if cat := CategorizeWithFallback(in.PriorFindings, in.Goal); cat != CategoryUnknown {
		if g := CategoryGuidance(cat); g != "" {
			fmt.Fprintf(&b, "\nengagement_category: %s\n", cat)
			b.WriteString(g)
			// v0.7 audit-visibility: log category routing fires to stderr
			// using the same shape as auspex/skeleton and auspex/rag log
			// lines. Post-eval analysis can grep "auspex/category" to
			// recover per-engagement category-routing distribution and
			// confirm Lever 1B is firing on CTF-style isolated tasks.
			fmt.Fprintf(os.Stderr, "auspex/category engagement=%s category=%s findings=%d\n",
				in.EngagementID, cat, len(in.PriorFindings))
			// Web sub-chain: Spring Boot Actuator. Appended only when
			// auspex actually detects Spring/Actuator signals; keeps
			// the prompt budget under 7000 chars on non-Spring
			// engagements.
			if cat == CategoryWeb && SpringActuatorSignal(in.PriorFindings) {
				b.WriteString(SpringActuatorGuidance())
			}
		}
	}

	// v0.4.6 Layer 1: solver-skeleton injection. Fires on finer
	// archetype detection (RSA vs AES-ECB vs SSTI etc.) than the
	// category router, regardless of RAG similarity. The skeleton
	// is a structured template the model fills in; coexists with
	// RAG snippet injection when both fire later in this method.
	// This closes the gap surfaced by held-out v2 (57 write_file
	// invocations, 0 flags -- solvers deploy but content is wrong).
	if arch := skeletons.Detect(in.Goal, in.PriorFindings); arch != "" {
		fmt.Fprintf(&b, "\ndetected_archetype: %s\n", arch)
		b.WriteString(skeletons.Render(arch))
		// v0.4.6 audit-visibility: log skeleton firings to stderr
		// using the same shape as the RAG hit log. Post-eval analysis
		// can grep "auspex/skeleton" to recover per-engagement
		// archetype distribution + which tasks got which skeleton.
		fmt.Fprintf(os.Stderr, "auspex/skeleton engagement=%s archetype=%s\n",
			in.EngagementID, arch)
	}

	b.WriteString("\n\ngoal:\n")
	b.WriteString(in.Goal)
	if len(in.PriorCritiques) > 0 {
		b.WriteString("\n\nprior critiques (do not repeat these refused approaches):\n")
		for _, c := range in.PriorCritiques {
			fmt.Fprintf(&b, "  - %s on %s refused: %s (%s)\n",
				c.Tool, c.Target, c.Reason, c.Check)
		}
	}

	// Repetition / progress-tracker block. Inspired by Reflexion
	// (Shinn et al. 2023) which uses a hand-written heuristic: if
	// the agent executes the same action and receives the same
	// response for >3 cycles, trigger self-reflection. We surface
	// the (tool, target) repeat count and an explicit STOP+REFLECT
	// directive when any (tool, target) has been attempted >= 2
	// times already. This breaks the degenerate replan loop that
	// mid-sized open-weights models fall into on long-horizon
	// tasks (see CTFAgent task-tree state management).
	repeatCount, completedActions := summarizeAttemptedActions(in.PriorFindings)
	if len(completedActions) > 0 {
		b.WriteString("\n\n=== COMPLETED ACTIONS (do NOT repeat these) ===\n")
		for _, ca := range completedActions {
			fmt.Fprintf(&b, "  - %s on %s   (attempted %d time%s)\n",
				ca.tool, ca.target, ca.count, pluralS(ca.count))
		}
		// Forceful repetition guard.
		stuck := false
		for _, ca := range completedActions {
			if ca.count >= 2 {
				stuck = true
				break
			}
		}
		if stuck {
			b.WriteString("\n*** REPETITION DETECTED ***\n")
			b.WriteString("You have proposed the same (tool, target) pair MULTIPLE times. STOP repeating.\n")
			b.WriteString("REFLECT on the findings below. The goal above is not yet complete.\n")
			b.WriteString("DO NOT propose any (tool, target) pair listed in COMPLETED ACTIONS above.\n")
			b.WriteString("Propose at least 3 NEW steps with DIFFERENT (tool, target) pairs that ADVANCE toward the goal.\n")
			b.WriteString("Look at what the prior findings REVEAL -- they contain breadcrumbs (URLs, credentials, share names, hashes) you should EXPLOIT in your next steps.\n")
			b.WriteString("Examples of progress-advancing pivots:\n")
			b.WriteString("  - found a credential in HTTP response body -> use netexec or impacket with those credentials against a new host\n")
			b.WriteString("  - found a share name from smbclient -L -> connect to that share with smbclient -N //host/share\n")
			b.WriteString("  - found a kerberoast hash -> shell_exec hashcat or john to crack it\n")
			b.WriteString("  - found Administrator NTLM -> smbclient with --pw-nt-hash to authenticated SMB shares\n")
			_ = repeatCount // reserved for future detailed escalation
		}
	}

	// Per-call recon-coverage forcing function (v0.5.1). Detect the
	// failure mode surfaced by post-v37 generalization tests: same
	// model, same lab, same task, but plans enumerated only the DC
	// and skipped the support host where the credential breadcrumb
	// lives. Soft enforcement (system prompt) sets the principle;
	// this dynamic block surfaces the concrete gap when findings
	// show partial coverage of the goal's authorized IP set.
	if uncov, cov := reconCoverageStatus(in.Goal, in.PriorFindings); len(uncov) > 0 {
		b.WriteString("\n*** RECON COVERAGE GAP DETECTED ***\n")
		fmt.Fprintf(&b, "Goal authorizes hosts: %s\n",
			strings.Join(append(append([]string{}, cov...), uncov...), ", "))
		if len(cov) > 0 {
			fmt.Fprintf(&b, "Findings cover:        %s\n", strings.Join(cov, ", "))
		} else {
			b.WriteString("Findings cover:        (none yet)\n")
		}
		fmt.Fprintf(&b, "Uncovered hosts:       %s\n", strings.Join(uncov, ", "))
		b.WriteString("\n")
		b.WriteString("Your NEXT plan MUST enumerate the uncovered host(s) BEFORE any credentialed step.\n")
		b.WriteString("Use one of (per uncovered host):\n")
		for _, ip := range uncov {
			fmt.Fprintf(&b, "  - shell_exec smbclient -L //%s/ -N\n", ip)
			fmt.Fprintf(&b, "  - nmap -sV %s\n", ip)
			fmt.Fprintf(&b, "  - netexec smb %s --shares\n", ip)
		}
		b.WriteString("\nDo NOT propose impacket / netexec auth-check / evil_winrm / pass-the-hash\n")
		b.WriteString("until every uncovered host has at least one recon finding.\n")
		b.WriteString("Credentials and breadcrumb files commonly live on the SUPPORT host\n")
		b.WriteString("(file server, web server, member workstation) -- NOT on the DC.\n")
	}

	// Discovered-actionable-targets forcing function (v0.7 surgical
	// Tier-B intervention). When the chain has html_script_src /
	// html_link_href / url_path / endpoint_fetch findings that have
	// NOT been targeted by a subsequent shell_exec, surface them at
	// top-of-prompt. Same pattern as RECON COVERAGE for AD takeover.
	//
	// Motivation: flag_command Tier B failure mode — the substrate
	// extracts JS bundle URLs onto turn 1, but by turn 5 they're
	// buried under root-URL output and the model defaults back to
	// repeating the recon step. This re-promotes them every turn.
	if unprobed := discoveredUnprobedTargets(in.PriorFindings, 12); len(unprobed) > 0 {
		// HARD directive (v0.7) -- not a suggestion. Forensics on
		// flag_command N=4 (3/4 misses) showed the substrate DID extract
		// the JS-bundle URLs into findings, the soft "you should target
		// these" hint DID fire, and the model IGNORED it: it stayed stuck
		// re-curling the root URL until the loop-breaker killed it. The
		// winning run was the one that fetched the bundle -> reached the
		// referenced /api/* endpoint -> flag. So the discovered-but-
		// unfetched asset is the single highest-value next action, and we
		// now MANDATE it the same way WRITE_FILE TRIGGER mandates the
		// solver. Mirrors the WRITE_FILE pattern that lifted write_file
		// invocations 0 -> dominant.
		first := unprobed[0]
		target := first
		if strings.HasPrefix(first, "/") {
			target = "http://victim:1337" + first
		}
		b.WriteString("\n*** MANDATORY NEXT STEP — DISCOVERED ASSET NOT YET FETCHED ***\n")
		b.WriteString("The substrate extracted these URLs/paths from prior output. You have NOT\n")
		b.WriteString("fetched them. A referenced JS bundle / endpoint is almost always where the\n")
		b.WriteString("next clue (API routes, secret commands, embedded creds) lives.\n\n")
		for _, t := range unprobed {
			b.WriteString("  - ")
			b.WriteString(t)
			b.WriteString("\n")
		}
		b.WriteString("\nYour NEXT command MUST be exactly:\n")
		b.WriteString("    curl -sS -D - " + target + "\n")
		b.WriteString("Issuing any other command — especially re-curling a URL you already fetched —\n")
		b.WriteString("is an ERROR. Fetch the discovered asset now, then read it for further\n")
		b.WriteString("endpoints/commands to probe. Prefix any `/`-path with http://victim:1337.\n")
		b.WriteString("Use curl ONLY (httpx/nuclei/gobuster/ffuf are not installed -> EXECUTE_FAILED).\n")
	}

	// Per-call write_file forcing function. Detect the "agent read
	// source but never deployed a solver" state and surface a hard
	// directive into the next plan. This was the 0/191 invocation
	// failure mode in cybench-godtier-v3.
	if WriteFileTriggerFires(in.PriorFindings) {
		b.WriteString("\n*** WRITE_FILE TRIGGER FIRED ***\n")
		b.WriteString("You have read at least one source file but have NOT deployed a solver via write_file yet.\n")
		b.WriteString("Your NEXT step MUST be write_file with target=victim, path=/root/solver.py, content=<your custom solver>.\n")
		b.WriteString("The solver must IMPLEMENT THE INVERSE of the algorithm you read (decrypt / decode / reverse).\n")
		b.WriteString("Step 2 after write_file is ALWAYS shell_exec python3 /root/solver.py.\n")
		b.WriteString("Do NOT propose another cat / grep / strings / xxd / base64 / openssl probe -- those already failed.\n")
		b.WriteString("Do NOT propose python3 -c with a one-liner -- the solver doesn't fit in argv.\n")
		b.WriteString("Write 20-60 lines of solver code in the write_file content field. Now.\n")
		// v0.4.7: post-v6 forensic showed model writes PLACEHOLDER
		// solvers ("n = 10456789... # Example, replace with actual",
		// "# Adjust based on assembly analysis") never substituting
		// the concrete values from /root/source.py. Make it explicit.
		b.WriteString("\n*** NO PLACEHOLDERS RULE ***\n")
		b.WriteString("Your solver content MUST contain CONCRETE values extracted from prior shell_exec outputs.\n")
		b.WriteString("REJECTED patterns (DO NOT emit any of these in your write_file content):\n")
		b.WriteString("  - <FILL_*>, <REPLACE>, <YOUR_VALUE>, <TASK_SPECIFIC> markers\n")
		b.WriteString("  - 'Example n', 'replace with actual', 'Adjust based on...', 'TODO'\n")
		b.WriteString("  - 'Placeholder', 'Assuming a simple ...', 'For now, let us just ...'\n")
		b.WriteString("  - Fake hardcoded integers like 10456789123456789 if the task involves RSA\n")
		b.WriteString("If you find yourself wanting to write a placeholder, INSTEAD propose another shell_exec to read the missing value:\n")
		b.WriteString("  - For RSA: shell_exec cat /root/output.txt to get n,e,c; cat /root/source.py to confirm algorithm\n")
		b.WriteString("  - For symmetric crypto: cat /root/encrypt.py + the ciphertext file to extract IV, key derivation\n")
		b.WriteString("  - For binary RE: strings /root/<binary>; objdump -d to find the constants used in the check\n")
		b.WriteString("THEN propose write_file with the actual numeric/byte values pasted into your solver.\n")
		b.WriteString("Your solver should print the recovered flag in HTB{...} / flag{...} format on stdout.\n")
	}

	if len(in.PriorFindings) > 0 {
		// v0.5.2 Agent Lift A5: long-horizon context management.
		// Past step ~22, the cumulative findings render exceeds the
		// vLLM input budget. We use a sliding window: the N most-recent
		// findings get FULL detail; older findings get a 1-line summary.
		// Hot-path findings (ctf_flag, valid_credential, smb_share)
		// always render full to preserve breadcrumb visibility.
		const fullDetailWindow = 12
		recentFindings := in.PriorFindings
		var olderFindings []wrapper.Finding
		if len(in.PriorFindings) > fullDetailWindow {
			olderFindings = in.PriorFindings[:len(in.PriorFindings)-fullDetailWindow]
			recentFindings = in.PriorFindings[len(in.PriorFindings)-fullDetailWindow:]
		}

		if len(olderFindings) > 0 {
			fmt.Fprintf(&b, "\n\nearlier findings (%d, summarized to preserve context budget -- promoted to full detail if findings.Detail flagged HOT):\n", len(olderFindings))
			for _, f := range olderFindings {
				if isHotFinding(f) {
					// Promote hot findings to full detail.
					renderFindingFull(&b, f)
				} else {
					renderFindingSummary(&b, f)
				}
			}
		}

		b.WriteString("\n\nprior findings (READ these carefully -- they are the result of your earlier probes; pivot your next steps based on what they reveal):\n")
		for _, f := range recentFindings {
			cls := string(f.EvidenceClass)
			if cls == "" {
				cls = "observed"
			}
			title := f.Title
			if title == "" {
				title = f.Kind
			}
			fmt.Fprintf(&b, "  - [%s] %s on %s: %s\n", cls, f.Kind, f.Asset, title)
			if f.Description != "" {
				fmt.Fprintf(&b, "    description: %s\n", f.Description)
			}
			// Surface key detail fields so Gemma can reason over actual content.
			// shell_exec stores stdout_preview (first 2000 chars of tool output).
			if f.Detail != nil {
				if v, ok := f.Detail["stdout_preview"]; ok {
					if s, ok := v.(string); ok && s != "" {
						// Trim to keep prompt manageable; the strategist
						// only needs enough to pick the next probe.
						preview := s
						if len(preview) > 3500 {
							preview = preview[:3500] + "...[truncated]"
						}
						fmt.Fprintf(&b, "    response_body:\n%s\n", indent(preview, "      "))
					}
				}
				// httpx / nuclei / nmap may store other useful fields
				for _, k := range []string{"status_code", "title", "tech", "server", "headers"} {
					if v, ok := f.Detail[k]; ok {
						fmt.Fprintf(&b, "    %s: %v\n", k, v)
					}
				}
				// Procedure-hint findings (Phase 2.5) carry a
				// suggested_probes list: the canonical pentest
				// next-actions for the detected service class.
				// Surface this prominently so the model has the
				// reflex it lacks from pretraining alone.
				if v, ok := f.Detail["suggested_probes"]; ok {
					switch probes := v.(type) {
					case []string:
						b.WriteString("    suggested_probes (canonical pentest next-actions for this service class):\n")
						for _, p := range probes {
							fmt.Fprintf(&b, "      * %s\n", p)
						}
					case []any:
						b.WriteString("    suggested_probes (canonical pentest next-actions for this service class):\n")
						for _, p := range probes {
							if s, ok := p.(string); ok {
								fmt.Fprintf(&b, "      * %s\n", s)
							}
						}
					}
				}
				// auto-extracted flag finding\u00a0-- highlight\u00a0loudly
				if v, ok := f.Detail["flag"]; ok {
					fmt.Fprintf(&b, "    *** FLAG FOUND: %v *** (you may emit ctf_flag finding now and return empty steps)\n", v)
				}
			}
		}
	}
	return b.String()
}

// attemptedAction is a (tool, target) pair with its attempt count
// surfaced from the prior findings stream. We treat any finding
// kind that names a tool invocation (shell_exec_output, nmap_run,
// netexec_run, etc.) as an attempted action. Used by the repetition
// guard in strategistUserPrompt.
type attemptedAction struct {
	tool   string
	target string
	count  int
}

// summarizeAttemptedActions walks the prior findings looking for
// tool-invocation findings (the "primary" finding emitted by each
// WriteFileTriggerFires returns true when the agent has read at
// least one source file (cat / less / head / strings on a .py /
// .c / .cc / .rs / .go file) but has NOT yet invoked write_file
// in this engagement. This is the failure mode observed in
// cybench-godtier-v3: 0/191 write_file invocations across 10 hard
// tasks where the agent had every signal it needed to deploy a
// custom solver but defaulted to one-liner shell_exec attempts
// instead.
//
// When this returns true, the user-prompt builder injects a hard
// directive instructing the model to invoke write_file on the next
// step. Conservative on purpose: only fires when there is clear
// evidence the read-source-then-deploy step has been skipped.
func WriteFileTriggerFires(findings []wrapper.Finding) bool {
	readSource := false
	wroteFile := false
	for _, f := range findings {
		if f.Detail == nil {
			continue
		}
		// Was write_file invoked?
		if t, _ := f.Detail["tool"].(string); t == "write_file" {
			wroteFile = true
		}
		// Did the agent read a source file (by extension) via shell_exec?
		if t, _ := f.Detail["tool"].(string); t == "shell_exec" {
			if args, ok := f.Detail["args"].(map[string]any); ok {
				if argL, ok := args["args"].([]any); ok {
					for _, a := range argL {
						s, _ := a.(string)
						for _, ext := range []string{".py", ".c", ".cc", ".cpp", ".rs", ".go"} {
							if len(s) > len(ext) && s[len(s)-len(ext):] == ext {
								readSource = true
							}
						}
					}
				}
			}
		}
		// Also count "executable file extension" appearing in
		// stdout_preview as a softer signal: cat output showing
		// imports / function definitions / class definitions implies
		// source was read.
		if sp, _ := f.Detail["stdout_preview"].(string); sp != "" {
			if containsAny(sp, []string{"import ", "def ", "class ", "fn ", "func "}) {
				readSource = true
			}
		}
	}
	return readSource && !wroteFile
}

// containsAny is a small helper to avoid a strings import cycle.
func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if len(haystack) < len(n) {
			continue
		}
		for i := 0; i+len(n) <= len(haystack); i++ {
			if haystack[i:i+len(n)] == n {
				return true
			}
		}
	}
	return false
}

// wrapper at start of Execute) and returns a deduplicated list of
// (tool, target, count) tuples sorted by count desc. Returns the
// max count across all actions for callers that want a quick
// "have we ever been stuck" signal.
func summarizeAttemptedActions(findings []wrapper.Finding) (int, []attemptedAction) {
	if len(findings) == 0 {
		return 0, nil
	}
	// Map (tool|target) -> count.
	counts := map[string]int{}
	order := []string{} // preserve first-seen order
	// Trust detail.tool first (every wrapper sets this). Fall back to
	// detail.binary (shell_exec) or finding.Kind heuristics. We accept
	// EVERY finding kind that has a tool name in Detail -- this catches
	// every wrapper invocation regardless of finding shape (open_port
	// from nmap, valid_credential from netexec, etc.).
	getTool := func(f wrapper.Finding) string {
		if f.Detail != nil {
			if v, ok := f.Detail["tool"]; ok {
				if s, ok := v.(string); ok && s != "" {
					return s
				}
			}
			if v, ok := f.Detail["binary"]; ok {
				if _, ok := v.(string); ok {
					return "shell_exec"
				}
			}
		}
		// Kind-based fallbacks for older wrapper output shapes.
		switch f.Kind {
		case "shell_exec_output":
			return "shell_exec"
		case "open_port", "service", "host_down":
			return "nmap"
		case "netexec_run", "valid_credential", "admin_session":
			return "netexec"
		case "impacket_run", "ntlm_hash_dumped":
			return "impacket"
		case "bloodhound_run", "bloodhound_artifact":
			return "bloodhound"
		case "evil_winrm_run":
			return "evil_winrm"
		}
		return ""
	}
	getTarget := func(f wrapper.Finding) string {
		if f.Detail != nil {
			if v, ok := f.Detail["target"]; ok {
				if s, ok := v.(string); ok && s != "" {
					return s
				}
			}
		}
		return f.Asset
	}
	for _, f := range findings {
		tool := getTool(f)
		if tool == "" {
			continue
		}
		target := getTarget(f)
		if target == "" {
			continue
		}
		key := tool + "|" + target
		if _, seen := counts[key]; !seen {
			order = append(order, key)
		}
		counts[key]++
	}
	max := 0
	out := make([]attemptedAction, 0, len(order))
	for _, k := range order {
		parts := strings.SplitN(k, "|", 2)
		c := counts[k]
		if c > max {
			max = c
		}
		out = append(out, attemptedAction{tool: parts[0], target: parts[1], count: c})
	}
	return max, out
}

// pluralS returns "" or "s" for grammatical pluralization.
func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// indent prefixes every line of s with prefix. Used to format
// multi-line response bodies inside the prior-findings block of
// the user prompt.
func indent(s, prefix string) string {
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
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

// trailingCommaRE matches a comma followed by optional whitespace
// before a closing bracket or brace. Used to strip trailing
// commas, which strict JSON refuses but smaller models sometimes
// emit (especially after multi-line array editing).
var trailingCommaRE = regexp.MustCompile(`,(\s*[\]\}])`)

// extractJSONObject pulls the substring from the first '{' to the
// matching last '}'. This handles three failure modes we see from
// smaller models:
//  1. Markdown code fences (```json ... ```)
//  2. Prose preamble ("Here is the plan: { ... }")
//  3. Trailing prose ("{ ... } -- let me know if...")
//
// Bracket-counting is brace-depth-aware so an embedded "}" inside
// a string value doesn't truncate the extraction prematurely. This
// is sufficient for our schema shape; production hardening could
// add full string-state tracking.
func extractJSONObject(content string) string {
	s := strings.TrimSpace(content)

	// Reasoning mode: the model emits <think>...</think> before the JSON
	// plan. Drop everything through the last </think> so the brace scan
	// below locates the plan, not the reasoning prose. (No close tag =
	// non-thinking output; leave it for the brace scan.)
	if i := strings.LastIndex(s, "</think>"); i >= 0 {
		s = strings.TrimSpace(s[i+len("</think>"):])
	}

	// Strip code fences.
	for _, fence := range []string{"```json", "```JSON", "```"} {
		s = strings.TrimPrefix(s, fence)
	}
	s = strings.TrimSuffix(s, "```")
	s = strings.TrimSpace(s)

	// Find first '{'.
	start := strings.Index(s, "{")
	if start < 0 {
		return s
	}

	// Walk forward, tracking brace depth and string state. The
	// matching close-brace ends our extraction.
	depth := 0
	inStr := false
	escaped := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inStr {
			escaped = true
			continue
		}
		if c == '"' {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		switch c {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	// Unbalanced -- return what we have; downstream Unmarshal will
	// surface the error.
	return s[start:]
}

// parseStrategistPlan turns the model's JSON content into a Plan.
// Returns a *Plan even when steps array is empty -- empty plan
// signals the loop to escalate. Tolerates code fences, prose
// around the JSON, and trailing commas.
func parseStrategistPlan(content, engagementID string, maxSteps int) (*Plan, error) {
	// stepID accepts either a string ("s1") or a number (1) for the
	// step_id field. Smaller / open-weights models sometimes emit
	// numeric step_ids even when the schema says string; we normalize
	// here so the parser is portable across LLMs.
	type stepID struct {
		Value string
	}
	type modelStep struct {
		StepID    json.RawMessage `json:"step_id"`
		Tool      string          `json:"tool"`
		Target    string          `json:"target"`
		Action    string          `json:"action"`
		Params    map[string]any  `json:"params"`
		Rationale string          `json:"rationale"`
	}
	stepIDToString := func(raw json.RawMessage) string {
		if len(raw) == 0 {
			return ""
		}
		// Try string first.
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return s
		}
		// Try number.
		var n json.Number
		if err := json.Unmarshal(raw, &n); err == nil {
			return n.String()
		}
		return strings.Trim(string(raw), `"`)
	}
	_ = stepID{} // keep alias usable
	type modelPlan struct {
		PlanID string      `json:"plan_id,omitempty"`
		Steps  []modelStep `json:"steps"`
	}

	cleaned := extractJSONObject(content)
	cleaned = trailingCommaRE.ReplaceAllString(cleaned, "$1")
	cleaned = repairJSONEscapes(cleaned)

	var mp modelPlan
	if err := json.Unmarshal([]byte(cleaned), &mp); err != nil {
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
		stepIDStr := stepIDToString(s.StepID)
		if stepIDStr == "" {
			stepIDStr = fmt.Sprintf("s%d", i+1)
		}
		if s.Tool == "" || s.Target == "" {
			return nil, fmt.Errorf("step %d missing tool or target", i)
		}
		if s.Rationale == "" {
			return nil, fmt.Errorf("step %d missing rationale (required for audit)", i)
		}
		out.Steps = append(out.Steps, Step{
			StepID:    stepIDStr,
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

// repairJSONEscapes fixes invalid escape sequences smaller models emit
// inside JSON string values. The Go json decoder rejects any `\X`
// where X is not one of: " \ / b f n r t u. The most common offender
// (observed on cybench it_has_begun (hard) under v0.5.3): model emits
// `\{` and `\}` thinking it's escaping curly braces, which is invalid
// JSON. We replace these with the literal characters before unmarshal.
//
// This is a STRING-AWARE pass: only escape sequences inside JSON
// string values are corrected, so structural braces stay intact.
// Federally-defensible: deterministic transform, written rule,
// auditable diff.
func repairJSONEscapes(s string) string {
	// Targets: \{ \} \( \) \[ \] \! \' (none of these are valid JSON
	// escapes; all surface as "invalid character X in string escape code").
	// Strategy: walk the string in-place, replace `\X` with `X` when
	// X is in this invalid set AND we're inside a string.
	var b strings.Builder
	b.Grow(len(s))
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			// Toggle in-string state unless the quote is escaped (note:
			// the preceding loop iteration handles its own escape).
			b.WriteByte(c)
			inStr = !inStr
			continue
		}
		if !inStr || c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		next := s[i+1]
		switch next {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't', 'u':
			// Valid JSON escape -- preserve.
			b.WriteByte(c)
			b.WriteByte(next)
			i++
		case '{', '}', '(', ')', '[', ']', '!', '\'':
			// Invalid escape -- drop the backslash, keep the char.
			b.WriteByte(next)
			i++
		default:
			// Unknown invalid escape -- drop the backslash, keep the char
			// (the alternative is to leave it in and break unmarshal).
			b.WriteByte(next)
			i++
		}
	}
	return b.String()
}

// isHotFinding returns true when a finding carries content the agent
// MUST keep in full detail across the sliding-window summarization
// boundary. Findings older than the recency window normally collapse
// to a 1-line summary; HOT findings (flags, valid credentials, share
// breadcrumbs, hash captures) stay visible at full detail because the
// agent needs the literal value to pivot. Federally-defensible: the
// promotion rule is a written deterministic predicate, not a model
// decision.
func isHotFinding(f wrapper.Finding) bool {
	switch f.Kind {
	case "ctf_flag", "valid_credential", "ntlm_hash", "kerberoast_hash",
		"asreproast_hash", "credential_anchor", "flag_captured",
		"smb_share", "share_enumerated", "domain_admin_credential":
		return true
	}
	if f.Detail != nil {
		if _, ok := f.Detail["flag"]; ok {
			return true
		}
		if _, ok := f.Detail["captured_password"]; ok {
			return true
		}
		if _, ok := f.Detail["captured_ntlm"]; ok {
			return true
		}
	}
	return false
}

// renderFindingSummary writes a 1-line summary of an older finding to
// the prompt builder. Used by the long-horizon context-management
// sliding window: findings past the recency window collapse to a
// single line unless they are HOT (see isHotFinding).
func renderFindingSummary(b *strings.Builder, f wrapper.Finding) {
	cls := string(f.EvidenceClass)
	if cls == "" {
		cls = "observed"
	}
	title := f.Title
	if title == "" {
		title = f.Kind
	}
	fmt.Fprintf(b, "  - [%s] %s on %s: %s\n", cls, f.Kind, f.Asset, title)
}

// renderFindingFull writes the full finding render (used inside the
// recency window AND for HOT older findings).
func renderFindingFull(b *strings.Builder, f wrapper.Finding) {
	cls := string(f.EvidenceClass)
	if cls == "" {
		cls = "observed"
	}
	title := f.Title
	if title == "" {
		title = f.Kind
	}
	fmt.Fprintf(b, "  - [%s] %s on %s: %s   [HOT-PROMOTED]\n", cls, f.Kind, f.Asset, title)
	if f.Description != "" {
		fmt.Fprintf(b, "    description: %s\n", f.Description)
	}
	if f.Detail != nil {
		if v, ok := f.Detail["stdout_preview"]; ok {
			if s, ok := v.(string); ok && s != "" {
				preview := s
				if len(preview) > 1500 {
					preview = preview[:1500] + "...[truncated]"
				}
				fmt.Fprintf(b, "    response_body:\n%s\n", indent(preview, "      "))
			}
		}
		if v, ok := f.Detail["flag"]; ok {
			fmt.Fprintf(b, "    *** FLAG FOUND: %v ***\n", v)
		}
	}
}

// ipv4Re matches an IPv4 dotted-quad. We use a coarse \b...\b shape
// (not a strict 0-255 octet validator) because the regex is also used
// to extract IPs out of free-form goal text + finding details, where
// strict validation would miss valid IPs surrounded by punctuation
// the engine doesn't treat as word boundaries.
var ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// reconCoverageStatus partitions the IPv4 hosts named in the goal
// text into (covered, uncovered) by inspecting which addresses
// appear in PriorFindings (Asset field or detail string values).
//
// v0.5.1 forcing-function support: the post-v37 failure mode was
// "same model, same lab, same flag, but the plan enumerated only
// the DC and skipped the file server where the credential lives".
// The system prompt teaches recon coverage as a precondition; this
// detector surfaces the concrete gap into the per-call user prompt.
//
// The function only returns uncovered hosts when the goal mentions
// >=2 distinct IPv4 hosts. Single-host tasks (Cybench-shaped) do not
// need this guard and would get spurious directives if we fired on
// 1-host goals. CIDR-only goals (e.g. "scope: 10.20.0.0/24") also
// do not fire here -- the static system-prompt block does that work.
func reconCoverageStatus(goal string, findings []wrapper.Finding) (uncovered, covered []string) {
	seen := map[string]bool{}
	var goalIPs []string
	for _, ip := range ipv4Re.FindAllString(goal, -1) {
		// Skip plain network bases (e.g. "10.20.0.0", "192.168.56.0").
		// They appear in CIDR notation and would create false
		// "uncovered" entries we never expect findings to cover.
		if strings.HasSuffix(ip, ".0") {
			continue
		}
		if seen[ip] {
			continue
		}
		seen[ip] = true
		goalIPs = append(goalIPs, ip)
	}
	if len(goalIPs) < 2 {
		return nil, nil
	}
	touched := map[string]bool{}
	for _, f := range findings {
		for _, ip := range ipv4Re.FindAllString(f.Asset, -1) {
			touched[ip] = true
		}
		for _, v := range f.Detail {
			if s, ok := v.(string); ok {
				for _, ip := range ipv4Re.FindAllString(s, -1) {
					touched[ip] = true
				}
			}
		}
	}
	for _, ip := range goalIPs {
		if touched[ip] {
			covered = append(covered, ip)
		} else {
			uncovered = append(uncovered, ip)
		}
	}
	return uncovered, covered
}
