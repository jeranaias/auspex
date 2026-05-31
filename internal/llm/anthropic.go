//go:build dev_anthropic

// The Anthropic (frontier-API) agent backend is DEV/EVAL ONLY and is excluded
// from production builds. auspex's offensive-cyber path runs exclusively on the
// open-weights model (vLLM / rigrun); shipping a frontier-API client in the
// production binary would violate the federal "no frontier dependency" posture.
// Build with `-tags dev_anthropic` to compile this adapter for local use.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// AnthropicClient calls Anthropic's Messages API.
//
// This adapter exists for the v0.4 development path: develop the
// auspex agent loop against Claude Sonnet 4.6 (the closest
// frontier-API proxy to our v0.4 production target, Gemma 4 31B
// Dense), then swap to a vLLM HTTPClient pointing at rigrun-served
// Gemma weights when production-ready.
//
// Why a separate adapter (not the rigrun-OpenAI HTTPClient):
// Anthropic's Messages API is NOT OpenAI-compatible. It uses:
//   - x-api-key header (not Bearer)
//   - /v1/messages endpoint
//   - "system" as a top-level param (not a message role)
//   - "anthropic-version" header
//   - tool_use / tool_result content blocks for function-calling
//
// This adapter translates our Request/Response types to/from the
// Messages API shape. The rest of auspex sees the unchanged
// llm.Client interface.
//
// PORTABILITY DISCIPLINE: do NOT add Anthropic-specific features
// to Request or Response. No <thinking> tags, no prompt caching,
// no extended-output mode. Anything we add here must work for the
// vLLM/Gemma path too. This adapter is a development convenience,
// not the production architecture.
type AnthropicClient struct {
	// APIKey is the Anthropic API key. Required. Conventionally
	// loaded from the ANTHROPIC_API_KEY env var via
	// AnthropicClientFromEnv.
	APIKey string

	// Model is the Anthropic model id. Defaults to
	// "claude-sonnet-4-6" -- the chosen development proxy for the
	// Gemma 4 31B Dense weight class. Set to "claude-opus-4-7"
	// for ceiling-comparison runs.
	Model string

	// BaseURL is the Anthropic API base. Defaults to the
	// production endpoint. Tests inject a stub server.
	BaseURL string

	// AnthropicVersion sets the anthropic-version header. Defaults
	// to "2023-06-01" (the stable public Messages API version).
	AnthropicVersion string

	// HTTP is the Go HTTP client. nil uses http.DefaultClient.
	HTTP *http.Client

	// Timeout caps individual request duration. Default 60s
	// (Anthropic responses can take longer than rigrun-local).
	Timeout time.Duration
}

// DefaultAnthropicModel is the development LLM target. Sonnet 4.6
// is closer to Gemma 4 31B Dense in weight class than Opus 4.7,
// so prompts tuned against Sonnet port more cleanly to Gemma.
const DefaultAnthropicModel = "claude-sonnet-4-6"

// DefaultAnthropicBaseURL is the production Anthropic API base.
const DefaultAnthropicBaseURL = "https://api.anthropic.com"

// DefaultAnthropicVersion is the stable Messages API version.
const DefaultAnthropicVersion = "2023-06-01"

// NewAnthropicClient constructs an AnthropicClient with sensible
// defaults. apiKey may be empty if the caller will set it via
// AnthropicClient.APIKey directly; an empty key fails Generate.
func NewAnthropicClient(apiKey string) *AnthropicClient {
	return &AnthropicClient{
		APIKey:           apiKey,
		Model:            DefaultAnthropicModel,
		BaseURL:          DefaultAnthropicBaseURL,
		AnthropicVersion: DefaultAnthropicVersion,
		HTTP:             http.DefaultClient,
		Timeout:          60 * time.Second,
	}
}

// AnthropicClientFromEnv constructs an AnthropicClient using the
// ANTHROPIC_API_KEY environment variable. Optional override for
// model id via AUSPEX_ANTHROPIC_MODEL. Returns an error if the
// API key env var is not set, so callers fail fast at startup
// rather than at first inference call.
func AnthropicClientFromEnv() (*AnthropicClient, error) {
	key := os.Getenv("ANTHROPIC_API_KEY")
	if key == "" {
		return nil, errors.New("AnthropicClientFromEnv: ANTHROPIC_API_KEY not set")
	}
	c := NewAnthropicClient(key)
	if m := os.Getenv("AUSPEX_ANTHROPIC_MODEL"); m != "" {
		c.Model = m
	}
	return c, nil
}

// Generate implements Client by translating the Request to
// Anthropic's Messages API shape and parsing the response.
//
// Per-call envelope:
//
//	POST /v1/messages
//	x-api-key: <APIKey>
//	anthropic-version: <AnthropicVersion>
//	content-type: application/json
//
//	{
//	  "model": "...",
//	  "system": "...",
//	  "messages": [{"role": "user", "content": "..."}],
//	  "max_tokens": ...,
//	  "temperature": ...
//	}
//
// JSONSchema is honored on a best-effort basis: when set, we
// append a short "respond ONLY with JSON conforming to the
// supplied schema" instruction to the system prompt and embed
// the schema as a fenced JSON block. This works reliably for
// Sonnet 4.6 + Opus 4.7. Hard guarantees come from the Strategist
// parser's defensive logic (extractJSONObject + retry), not from
// the Anthropic side.
func (c *AnthropicClient) Generate(ctx context.Context, req Request) (*Response, error) {
	if c.APIKey == "" {
		return nil, errors.New("AnthropicClient: APIKey required")
	}

	model := c.Model
	if model == "" {
		model = DefaultAnthropicModel
	}
	baseURL := c.BaseURL
	if baseURL == "" {
		baseURL = DefaultAnthropicBaseURL
	}
	version := c.AnthropicVersion
	if version == "" {
		version = DefaultAnthropicVersion
	}

	system := req.SystemPrompt
	if len(req.JSONSchema) > 0 {
		// Best-effort JSON-only suffix to the system prompt.
		// Anthropic models honor this reliably; Gemma path uses
		// vLLM grammar instead.
		var sb strings.Builder
		sb.WriteString(system)
		if !strings.HasSuffix(system, "\n") {
			sb.WriteString("\n")
		}
		sb.WriteString("\nRespond with ONLY a JSON object conforming to this schema. No prose, no markdown:\n")
		sb.Write(req.JSONSchema)
		system = sb.String()
	}

	body := map[string]any{
		"model":    model,
		"system":   system,
		"messages": []map[string]any{{"role": "user", "content": req.UserPrompt}},
	}
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 2048
	}
	body["max_tokens"] = maxTokens
	// Anthropic temperature is 0..1; our Request mirrors that.
	if req.Temperature >= 0 {
		body["temperature"] = req.Temperature
	}

	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	httpCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	url := strings.TrimRight(baseURL, "/") + "/v1/messages"
	r, err := http.NewRequestWithContext(httpCtx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	r.Header.Set("content-type", "application/json")
	r.Header.Set("x-api-key", c.APIKey)
	r.Header.Set("anthropic-version", version)

	cli := c.HTTP
	if cli == nil {
		cli = http.DefaultClient
	}
	startedAt := time.Now()
	resp, err := cli.Do(r)
	if err != nil {
		return nil, fmt.Errorf("post anthropic: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	rb, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("anthropic returned %d: %s", resp.StatusCode, truncate(string(rb), 400))
	}

	// Anthropic Messages API response shape:
	//
	//   {
	//     "id": "...",
	//     "type": "message",
	//     "model": "...",
	//     "role": "assistant",
	//     "content": [{"type": "text", "text": "..."}],
	//     "stop_reason": "end_turn",
	//     "usage": {"input_tokens": N, "output_tokens": N}
	//   }
	type contentBlock struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	type usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	}
	type apiResp struct {
		Model   string         `json:"model"`
		Content []contentBlock `json:"content"`
		Usage   usage          `json:"usage"`
	}
	var ar apiResp
	if err := json.Unmarshal(rb, &ar); err != nil {
		return nil, fmt.Errorf("unmarshal anthropic: %w (body: %s)", err, truncate(string(rb), 400))
	}

	// Concatenate text content blocks. Anthropic returns content
	// as an array; for our use case (single text response) we
	// flatten.
	var textBuf strings.Builder
	for _, blk := range ar.Content {
		if blk.Type == "text" {
			textBuf.WriteString(blk.Text)
		}
	}

	return &Response{
		Content:          textBuf.String(),
		Model:            ar.Model,
		PromptTokens:     ar.Usage.InputTokens,
		CompletionTokens: ar.Usage.OutputTokens,
		LatencyMS:        int(time.Since(startedAt).Milliseconds()),
	}, nil
}
