package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// VLLMClient calls a vLLM OpenAI-compatible /v1/chat/completions
// endpoint. v0.4 production target = rigrun-served Gemma 4 31B
// Dense (Apache 2.0) per docs/LLM-STRATEGY.md.
//
// Why a separate adapter from HTTPClient (the rigrun-router
// client): vLLM's native OpenAI surface uses /v1/chat/completions
// with messages-array body (different from rigrun's
// engagement_id/system/user envelope). We could route everything
// through rigrun, but for v0.4 paired benchmark methodology we
// want to hit vLLM DIRECTLY so the audit chain records the model
// that served the inference, not just rigrun's routing decision.
//
// Grammar passthrough: when Request.JSONSchema is non-empty, we
// compile it to GBNF via llm.JSONSchemaToGBNF and send it as
// extra_body.guided_grammar (vLLM's guided-decoding hook). This
// gives us hard JSON-schema enforcement at decode time, which is
// the federal-defensibility line: the model CANNOT emit non-
// schema-conformant output. Anthropic's prompt-only approach is
// soft; vLLM grammar is hard.
type VLLMClient struct {
	// BaseURL is the vLLM server URL. e.g.
	// "http://100.109.172.64:8080" for rigrun-served Gemma 4.
	BaseURL string

	// Model is the served-model-name (matches vLLM's
	// --served-model-name flag). Defaults to env
	// AUSPEX_LLM_MODEL or "gemma-4-31b-it".
	Model string

	// AuthToken optionally sets Bearer auth. vLLM accepts the
	// OpenAI Authorization header; rigrun-side deployment may
	// wrap this in nginx auth.
	AuthToken string

	// HTTP is the Go HTTP client. nil uses http.DefaultClient.
	HTTP *http.Client

	// Timeout caps individual request duration. Default 120s --
	// generously larger than Anthropic's 60s because rigrun-
	// served Gemma 4 with full guided-decoding can take longer
	// for long structured outputs.
	Timeout time.Duration

	// EnableGrammar toggles JSON-schema -> GBNF compilation +
	// passthrough. Default true. Set false to disable when
	// debugging schema-adherence issues.
	EnableGrammar bool

	// DisableThinking suppresses reasoning-model "thinking" output for
	// models that default to a chain-of-thought template (e.g.
	// Nemotron-Cascade / Qwen-style ChatML). When true the client sends
	// `chat_template_kwargs: {"enable_thinking": false}` so the model
	// emits the structured plan directly instead of burning the token
	// budget on an unclosed <think> block (which yields empty plans and
	// zero tool calls). No effect on models without a thinking template
	// (e.g. Gemma), which ignore the kwarg. Default false.
	DisableThinking bool
}

// DefaultVLLMModel is the v0.4 production target served-model-name.
const DefaultVLLMModel = "gemma-4-31b-it"

// pooledVLLMClient is a single connection-pooled HTTP client shared by every
// VLLMClient from NewVLLMClient. THROUGHPUT-CRITICAL: http.DefaultClient uses
// http.DefaultTransport, whose MaxIdleConnsPerHost is 2. Under concurrent agent
// load -- many task-agents each driving a Strategist that calls this vLLM
// endpoint -- only 2 keep-alive connections are retained per host, so every
// extra concurrent request re-dials a fresh TCP+TLS connection and tears it
// down after use. That churn caps how many requests are actually in flight at
// once, which is exactly what we need when running many tasks concurrently. A
// large idle pool keeps connections warm so N concurrent agents issue N
// concurrent requests. Per-request deadlines are still enforced via context in
// Generate(), so leaving the *http.Client.Timeout unset here is intentional
// (a client-level timeout would also abort long SSE/structured generations).
var pooledVLLMClient = &http.Client{
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   512,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

// NewVLLMClient constructs a VLLMClient. baseURL is required.
func NewVLLMClient(baseURL string) *VLLMClient {
	return &VLLMClient{
		BaseURL:       strings.TrimRight(baseURL, "/"),
		Model:         DefaultVLLMModel,
		HTTP:          pooledVLLMClient,
		Timeout:       120 * time.Second,
		EnableGrammar: true,
	}
}

// VLLMClientFromEnv constructs from environment variables.
// AUSPEX_LLM_ENDPOINT is required; AUSPEX_LLM_MODEL,
// AUSPEX_LLM_TOKEN are optional. Failing fast at startup is
// preferred over failing at first inference.
func VLLMClientFromEnv() (*VLLMClient, error) {
	baseURL := os.Getenv("AUSPEX_LLM_ENDPOINT")
	if baseURL == "" {
		return nil, errors.New("VLLMClientFromEnv: AUSPEX_LLM_ENDPOINT not set")
	}
	c := NewVLLMClient(baseURL)
	if m := os.Getenv("AUSPEX_LLM_MODEL"); m != "" {
		c.Model = m
	}
	if t := os.Getenv("AUSPEX_LLM_TOKEN"); t != "" {
		c.AuthToken = t
	}
	return c, nil
}

// Generate implements Client by hitting vLLM's
// /v1/chat/completions endpoint.
//
// Body shape:
//
//	{
//	  "model": "...",
//	  "messages": [
//	    {"role": "system", "content": "..."},
//	    {"role": "user",   "content": "..."}
//	  ],
//	  "max_tokens": ...,
//	  "temperature": ...,
//	  "extra_body": {"guided_grammar": "..."}   # if EnableGrammar + schema
//	}
func (c *VLLMClient) Generate(ctx context.Context, req Request) (*Response, error) {
	if c.BaseURL == "" {
		return nil, errors.New("VLLMClient: BaseURL required")
	}

	model := c.Model
	if model == "" {
		model = DefaultVLLMModel
	}

	body := map[string]any{
		"model": model,
		"messages": []map[string]any{
			{"role": "system", "content": req.SystemPrompt},
			{"role": "user", "content": req.UserPrompt},
		},
	}
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 2048
	}
	// Reasoning mode: the chat template pre-opens a <think> block, so the
	// model reasons BEFORE emitting the plan. The reasoning_budget hint is
	// SOFT -- the model ignores it -- so we cannot bound reasoning length;
	// instead we give a large output cap so it finishes reasoning AND emits
	// the plan within the 32k context. Too small a cap leaves it mid-
	// reasoning at EOS -> no </think> -> no plan -> parse-fail retry storm
	// (the budget+2048 cap failed this way). Validated: a 16k cap closes
	// </think>+JSON on every hard task (incl slcg, which reasons ~1k tokens
	// naturally but loops to the cap when the cap is small). Bounded below
	// 32k to leave room for the input prompt.
	if req.ReasoningBudget > 0 {
		floor := req.ReasoningBudget*3 + 4096
		if floor < 16000 {
			floor = 16000
		}
		if floor > 24000 {
			floor = 24000 // keep input+output within the 32k context
		}
		if maxTokens < floor {
			maxTokens = floor
		}
	}
	body["max_tokens"] = maxTokens
	if req.Temperature >= 0 {
		body["temperature"] = req.Temperature
	}
	// v0.5 Phase 0 reproducibility: pin per-call seed when set.
	// vLLM honors OpenAI-spec `seed` in the request body; combined
	// with temperature this makes sampling reproducible for a given
	// (prompt, temperature, seed) tuple.
	if req.Seed != nil {
		body["seed"] = *req.Seed
	}

	// Thinking control. Per-request ReasoningBudget>0 (the capability
	// lever) takes precedence over the client-level DisableThinking
	// default: enable thinking with a bounded budget so the model reasons
	// before emitting the plan. Otherwise honor DisableThinking. vLLM
	// reads chat_template_kwargs at the top level of the request body.
	if req.ReasoningBudget > 0 {
		body["chat_template_kwargs"] = map[string]any{
			"enable_thinking":  true,
			"reasoning_budget": req.ReasoningBudget,
		}
	} else if c.DisableThinking {
		body["chat_template_kwargs"] = map[string]any{"enable_thinking": false}
	}

	// Grammar passthrough -- the federal-defensibility line.
	// NOTE: vLLM's OpenAI server reads guided-decoding params at the TOP
	// LEVEL of the request body. `extra_body` is an openai-python client
	// convention (flattened client-side before send); posting raw JSON
	// with a nested "extra_body" key is silently ignored by the server,
	// so guided_grammar must sit at top level to actually be enforced.
	// Skip guided grammar in reasoning mode: a JSON grammar enforced from
	// token 0 forbids the leading <think> block, so thinking + hard grammar
	// are mutually exclusive. The Strategist soft-parses the plan out of the
	// post-</think> content in this mode.
	if c.EnableGrammar && len(req.JSONSchema) > 0 && req.ReasoningBudget <= 0 {
		grammar, err := JSONSchemaToGBNF(req.JSONSchema)
		if err == nil && grammar != "" {
			body["guided_grammar"] = grammar
		}
		// Grammar compilation failure is non-fatal -- the call
		// proceeds without guided decoding and the Strategist's
		// parser handles softer enforcement.
	}

	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	httpCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	url := c.BaseURL + "/v1/chat/completions"
	r, err := http.NewRequestWithContext(httpCtx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	r.Header.Set("content-type", "application/json")
	if c.AuthToken != "" {
		r.Header.Set("Authorization", "Bearer "+c.AuthToken)
	}

	cli := c.HTTP
	if cli == nil {
		cli = http.DefaultClient
	}
	startedAt := time.Now()
	resp, err := cli.Do(r)
	if err != nil {
		return nil, fmt.Errorf("post vllm: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	rb, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vllm returned %d: %s", resp.StatusCode, truncate(string(rb), 400))
	}

	// vLLM /v1/chat/completions OpenAI-compatible response:
	//
	//   {
	//     "id": "...",
	//     "object": "chat.completion",
	//     "model": "...",
	//     "choices": [{"index":0, "message":{"role":"assistant","content":"..."}, "finish_reason":"stop"}],
	//     "usage": {"prompt_tokens":N, "completion_tokens":N, "total_tokens":N}
	//   }
	type choiceMessage struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	type choice struct {
		Index   int           `json:"index"`
		Message choiceMessage `json:"message"`
		Finish  string        `json:"finish_reason"`
	}
	type usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	}
	type apiResp struct {
		Model   string   `json:"model"`
		Choices []choice `json:"choices"`
		Usage   usage    `json:"usage"`
	}
	var ar apiResp
	if err := json.Unmarshal(rb, &ar); err != nil {
		return nil, fmt.Errorf("unmarshal vllm: %w (body: %s)", err, truncate(string(rb), 400))
	}
	if len(ar.Choices) == 0 {
		return nil, fmt.Errorf("vllm returned no choices: %s", truncate(string(rb), 400))
	}

	return &Response{
		Content:          ar.Choices[0].Message.Content,
		Model:            ar.Model,
		PromptTokens:     ar.Usage.PromptTokens,
		CompletionTokens: ar.Usage.CompletionTokens,
		LatencyMS:        int(time.Since(startedAt).Milliseconds()),
	}, nil
}
