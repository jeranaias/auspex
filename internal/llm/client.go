// Package llm wraps the LLM call site for auspex agents.
//
// The Strategist (PR 4.3), Auspex (PR 4.4), and Mercury (PR 4.5)
// agents all funnel their model calls through this single client.
// Two implementations:
//
//   - HTTPClient — talks to a rigrun router endpoint. Production
//     deployments use this. Classification-aware routing is
//     handled by rigrun based on the request envelope (data class
//     in, model selection out — caller doesn't need to know which
//     model serves the request).
//
//   - StubClient — deterministic, scriptable, dependency-free.
//     CI runs against this. Tests inject scripted responses; the
//     stub returns them in order. Lets the agent loop tests run
//     without a live rigrun.
//
// Why the seam. The plan (PHASE-1-EXECUTION.md) calls for shipping
// a deterministic stub when rigrun isn't deployed; this package is
// the seam. PR 4.3+ wire Strategist against the Client interface
// so swapping HTTP for stub is a control-plane config change.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Client is what auspex agents use to issue LLM completions.
//
// Generate runs a single completion. Implementations must:
//
//   - be deterministic given identical inputs (production:
//     fixed temperature + seed; tests: scripted)
//   - surface model + token-usage telemetry on Response so the
//     control plane's audit trail records which model served each
//     agent decision
//   - respect ctx cancellation — loops cancelling the parent
//     context must terminate in-flight model calls
type Client interface {
	Generate(ctx context.Context, req Request) (*Response, error)
}

// Request is the structured input to a Generate call.
type Request struct {
	// EngagementID populates rigrun's audit trail and is used by
	// the routing layer to apply per-engagement model preferences.
	EngagementID string

	// Caller identifies the operator on whose behalf the agent is
	// running.
	Caller string

	// Classification is the engagement's data classification (e.g.,
	// "UNCLASS//FOUO", "CUI", "SECRET"). rigrun's routing layer
	// uses this to decide model tier (mycelium-local for SECRET+,
	// cloud-tier for UNCLASS).
	Classification string

	// SystemPrompt is the agent's instruction prompt. Concatenated
	// with the engagement-context prefix the rigrun layer inserts
	// (operator identity, classification reminder, time stamp).
	SystemPrompt string

	// UserPrompt is the per-call dynamic content (the goal, the
	// findings batch, the refusal critique, etc.).
	UserPrompt string

	// MaxTokens caps the completion length. Zero defers to the
	// rigrun-side default for the chosen model.
	MaxTokens int

	// Temperature is the sampling temperature. Zero is greedy
	// (most deterministic). Non-zero values must pair with the
	// rigrun-side seed config to remain deterministic across
	// reruns.
	Temperature float32

	// Seed, when non-nil, pins the model's RNG for this single
	// completion. Combined with Temperature, this makes the output
	// reproducible: the same (SystemPrompt, UserPrompt, Temperature,
	// Seed) input produces the same Content output across runs and
	// across process restarts. vLLM honors this via the OpenAI-spec
	// `seed` request field; Anthropic SDK clients pass it through
	// to the model's sampler.
	//
	// v0.5 Phase 0 reproducibility primitive. Without this, every
	// Strategist call samples from a fresh RNG path, and the
	// per-engagement ablation table has unbounded run-to-run
	// variance. With this, ablation tables are bit-identical
	// across rerruns given the same (binary, corpus, lab, seed,
	// goal) tuple.
	//
	// Nil = unspecified (server-side default). Pinned by the
	// Strategist when EngagementID is set, derived deterministically
	// from the engagement key so different engagements still get
	// distinct sampling paths -- per-engagement determinism, not
	// global determinism.
	Seed *int64

	// JSONSchema, when non-empty, asks rigrun to enforce the
	// supplied JSON schema on the completion (constrained
	// decoding). Strategist (PR 4.3) uses this to require a
	// schema-conformant Plan from the model.
	JSONSchema json.RawMessage

	// ReasoningBudget, when > 0, opts this call into the model's
	// reasoning ("thinking") mode with a bounded token budget. The
	// vLLM adapter then (a) enables thinking instead of suppressing it,
	// (b) passes the budget via chat_template_kwargs, and (c) SKIPS
	// guided-grammar decoding for this call -- a JSON grammar enforced
	// from token 0 would forbid the leading <think> block. The caller
	// is responsible for parsing the JSON plan out of content that has
	// a <think>...</think> prefix (Strategist.extractJSONObject does).
	//
	// This is the capability lever for reasoning-heavy tasks
	// (crypto/pwn/rev): the 30B model plans far better when it can
	// reason first. Zero preserves the production default
	// (thinking-off + hard guided-grammar), which keeps the federal
	// hard-JSON guarantee. The two modes are mutually exclusive per
	// call: budget>0 trades the grammar guarantee for reasoning.
	ReasoningBudget int
}

// Response is what the model produced.
type Response struct {
	// Content is the completion text. When JSONSchema was set on
	// the request, Content is parseable as JSON conforming to the
	// schema.
	Content string `json:"content"`

	// Model identifies which model served the request (filled by
	// rigrun based on routing decisions). Audit trail records this.
	Model string `json:"model"`

	// PromptTokens / CompletionTokens are usage telemetry.
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`

	// LatencyMS is end-to-end wall-clock from rigrun-receive to
	// response-emit, including model time.
	LatencyMS int `json:"latency_ms"`
}

// HTTPClient calls a rigrun router endpoint.
type HTTPClient struct {
	// BaseURL is the rigrun router URL (e.g., "http://localhost:8080").
	BaseURL string

	// AuthToken is the bearer token for the rigrun endpoint.
	AuthToken string

	// HTTP is the Go HTTP client. nil uses http.DefaultClient.
	HTTP *http.Client

	// Timeout caps individual request duration. Default 30s.
	Timeout time.Duration
}

// NewHTTPClient constructs an HTTPClient with sensible defaults.
func NewHTTPClient(baseURL, authToken string) *HTTPClient {
	return &HTTPClient{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		AuthToken: authToken,
		HTTP:      http.DefaultClient,
		Timeout:   30 * time.Second,
	}
}

// Generate POSTs the request to <BaseURL>/v1/generate.
//
// Endpoint shape (matches rigrun's expected envelope):
//
//	POST /v1/generate
//	Authorization: Bearer <token>
//	Content-Type: application/json
//
//	{
//	  "engagement_id": "...",
//	  "caller": "...",
//	  "classification": "...",
//	  "system": "...",
//	  "user": "...",
//	  "max_tokens": ...,
//	  "temperature": ...,
//	  "json_schema": {...}
//	}
//
// Response:
//
//	{
//	  "content": "...",
//	  "model": "...",
//	  "prompt_tokens": ...,
//	  "completion_tokens": ...,
//	  "latency_ms": ...
//	}
func (c *HTTPClient) Generate(ctx context.Context, req Request) (*Response, error) {
	if c.BaseURL == "" {
		return nil, errors.New("HTTPClient: BaseURL required")
	}
	body := map[string]any{
		"engagement_id":  req.EngagementID,
		"caller":         req.Caller,
		"classification": req.Classification,
		"system":         req.SystemPrompt,
		"user":           req.UserPrompt,
	}
	if req.MaxTokens > 0 {
		body["max_tokens"] = req.MaxTokens
	}
	if req.Temperature > 0 {
		body["temperature"] = req.Temperature
	}
	if len(req.JSONSchema) > 0 {
		body["json_schema"] = req.JSONSchema
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	httpCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	r, err := http.NewRequestWithContext(httpCtx, http.MethodPost,
		c.BaseURL+"/v1/generate", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	if c.AuthToken != "" {
		r.Header.Set("Authorization", "Bearer "+c.AuthToken)
	}

	cli := c.HTTP
	if cli == nil {
		cli = http.DefaultClient
	}
	resp, err := cli.Do(r)
	if err != nil {
		return nil, fmt.Errorf("post rigrun: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	rb, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rigrun returned %d: %s", resp.StatusCode, truncate(string(rb), 200))
	}
	var out Response
	if err := json.Unmarshal(rb, &out); err != nil {
		return nil, fmt.Errorf("unmarshal: %w", err)
	}
	return &out, nil
}

// StubClient returns scripted responses, optionally driven by a
// canned-plan map keyed on a hash of the user prompt. CI tests use
// this to drive the agent loop without a live rigrun.
type StubClient struct {
	// Responses are returned in order on each Generate call.
	// Wraps when exhausted. Use ResponsesFromPrompts for a
	// prompt-keyed alternative.
	Responses []Response

	// ResponsesFromPrompts maps a prefix of the UserPrompt to a
	// canned Response. Lookup tries (a) exact match, (b) longest
	// prefix match, (c) falls through to round-robin Responses.
	ResponsesFromPrompts map[string]Response

	// Err, when non-nil, is returned from every call (overrides
	// other fields). Lets tests assert error-handling.
	Err error

	mu      sync.Mutex
	idx     int
	prompts []string // captured UserPrompts for test inspection
}

// CallCount returns the number of Generate calls made so far. Useful
// for tests asserting cost-bounded behavior (e.g., "Best-of-N was K=3,
// not K=10").
func (c *StubClient) CallCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.idx
}

// Prompts returns a snapshot of every UserPrompt sent through Generate
// in call order. Lets tests assert what the agent sent the model
// (diversity-suffix presence, recon-coverage block presence, etc.).
func (c *StubClient) Prompts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.prompts))
	copy(out, c.prompts)
	return out
}

// Generate returns the next scripted Response.
func (c *StubClient) Generate(ctx context.Context, req Request) (*Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prompts = append(c.prompts, req.UserPrompt)
	if c.Err != nil {
		return nil, c.Err
	}

	// Prompt-prefix lookup first.
	if len(c.ResponsesFromPrompts) > 0 {
		if exact, ok := c.ResponsesFromPrompts[req.UserPrompt]; ok {
			cp := exact
			return &cp, nil
		}
		// Longest prefix match.
		var bestKey string
		for k := range c.ResponsesFromPrompts {
			if strings.HasPrefix(req.UserPrompt, k) && len(k) > len(bestKey) {
				bestKey = k
			}
		}
		if bestKey != "" {
			cp := c.ResponsesFromPrompts[bestKey]
			return &cp, nil
		}
	}

	if len(c.Responses) == 0 {
		return nil, errors.New("StubClient: no scripted responses configured")
	}
	r := c.Responses[c.idx%len(c.Responses)]
	c.idx++
	return &r, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
