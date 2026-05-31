//go:build dev_anthropic

package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeAnthropicAPI returns a stub server that mimics Anthropic's
// Messages API response shape. Tests inject it via the
// AnthropicClient.BaseURL field so no real API calls happen in CI.
func fakeAnthropicAPI(t *testing.T, want func(req map[string]any), respBody string, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		if r.Header.Get("x-api-key") == "" {
			t.Errorf("missing x-api-key header")
		}
		if r.Header.Get("anthropic-version") == "" {
			t.Errorf("missing anthropic-version header")
		}
		if r.Header.Get("content-type") != "application/json" {
			t.Errorf("content-type=%q", r.Header.Get("content-type"))
		}
		if want != nil {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode body: %v", err)
			}
			want(body)
		}
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
}

func TestAnthropicClient_Generate_HappyPath(t *testing.T) {
	respBody := `{
		"id": "msg_01",
		"type": "message",
		"model": "claude-sonnet-4-6",
		"role": "assistant",
		"content": [{"type": "text", "text": "Hello, auspex."}],
		"stop_reason": "end_turn",
		"usage": {"input_tokens": 12, "output_tokens": 5}
	}`
	srv := fakeAnthropicAPI(t, func(req map[string]any) {
		if req["model"] != "claude-sonnet-4-6" {
			t.Errorf("model=%v", req["model"])
		}
		msgs, ok := req["messages"].([]any)
		if !ok || len(msgs) != 1 {
			t.Errorf("messages=%v", req["messages"])
		}
		if req["system"] != "be brief" {
			t.Errorf("system=%v", req["system"])
		}
	}, respBody, http.StatusOK)
	defer srv.Close()

	c := NewAnthropicClient("test-key")
	c.BaseURL = srv.URL

	resp, err := c.Generate(context.Background(), Request{
		SystemPrompt: "be brief",
		UserPrompt:   "hi",
		Temperature:  0,
		MaxTokens:    16,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Content != "Hello, auspex." {
		t.Errorf("Content=%q", resp.Content)
	}
	if resp.Model != "claude-sonnet-4-6" {
		t.Errorf("Model=%q", resp.Model)
	}
	if resp.PromptTokens != 12 || resp.CompletionTokens != 5 {
		t.Errorf("usage = (%d, %d)", resp.PromptTokens, resp.CompletionTokens)
	}
	if resp.LatencyMS < 0 {
		t.Errorf("LatencyMS = %d", resp.LatencyMS)
	}
}

func TestAnthropicClient_Generate_AppendsJSONSchemaToSystem(t *testing.T) {
	srv := fakeAnthropicAPI(t, func(req map[string]any) {
		sys, _ := req["system"].(string)
		if !strings.Contains(sys, "be a planner") {
			t.Errorf("original system prompt lost: %q", sys)
		}
		if !strings.Contains(sys, "ONLY a JSON object") {
			t.Errorf("JSON-only suffix not appended: %q", sys)
		}
		if !strings.Contains(sys, `"steps"`) {
			t.Errorf("schema not embedded: %q", sys)
		}
	},
		`{"id":"x","type":"message","model":"m","role":"assistant","content":[{"type":"text","text":"{}"}],"usage":{"input_tokens":1,"output_tokens":1}}`,
		http.StatusOK)
	defer srv.Close()

	c := NewAnthropicClient("k")
	c.BaseURL = srv.URL
	_, err := c.Generate(context.Background(), Request{
		SystemPrompt: "be a planner",
		UserPrompt:   "plan",
		JSONSchema:   json.RawMessage(`{"type":"object","required":["steps"]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAnthropicClient_Generate_NonOK(t *testing.T) {
	srv := fakeAnthropicAPI(t, nil,
		`{"type":"error","error":{"type":"invalid_request_error","message":"bad"}}`,
		http.StatusBadRequest)
	defer srv.Close()

	c := NewAnthropicClient("k")
	c.BaseURL = srv.URL
	_, err := c.Generate(context.Background(), Request{UserPrompt: "x"})
	if err == nil {
		t.Fatal("expected error on 400")
	}
	if !strings.Contains(err.Error(), "400") {
		t.Errorf("error should mention status: %v", err)
	}
}

func TestAnthropicClient_Generate_RequiresAPIKey(t *testing.T) {
	c := &AnthropicClient{} // no APIKey
	_, err := c.Generate(context.Background(), Request{UserPrompt: "x"})
	if err == nil {
		t.Fatal("expected error on missing API key")
	}
	if !strings.Contains(err.Error(), "APIKey") {
		t.Errorf("error should mention APIKey: %v", err)
	}
}

func TestAnthropicClient_Generate_ConcatenatesMultipleTextBlocks(t *testing.T) {
	srv := fakeAnthropicAPI(t, nil,
		`{"id":"x","type":"message","model":"m","role":"assistant",
		  "content":[
			{"type":"text","text":"part 1 "},
			{"type":"text","text":"part 2"}
		  ],
		  "usage":{"input_tokens":1,"output_tokens":1}}`,
		http.StatusOK)
	defer srv.Close()

	c := NewAnthropicClient("k")
	c.BaseURL = srv.URL
	resp, err := c.Generate(context.Background(), Request{UserPrompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Content != "part 1 part 2" {
		t.Errorf("Content=%q", resp.Content)
	}
}

func TestAnthropicClient_Generate_ContextCancellation(t *testing.T) {
	// Slow handler that sleeps longer than the test ctx allows.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewAnthropicClient("k")
	c.BaseURL = srv.URL
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.Generate(ctx, Request{UserPrompt: "x"})
	if err == nil {
		t.Fatal("expected error on context cancellation")
	}
}

func TestNewAnthropicClient_Defaults(t *testing.T) {
	c := NewAnthropicClient("test")
	if c.Model != DefaultAnthropicModel {
		t.Errorf("default Model = %q, want %q", c.Model, DefaultAnthropicModel)
	}
	if c.BaseURL != DefaultAnthropicBaseURL {
		t.Errorf("default BaseURL = %q", c.BaseURL)
	}
	if c.AnthropicVersion != DefaultAnthropicVersion {
		t.Errorf("default Version = %q", c.AnthropicVersion)
	}
	if c.Timeout != 60*time.Second {
		t.Errorf("default Timeout = %v", c.Timeout)
	}
}

func TestAnthropicClientFromEnv(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	if _, err := AnthropicClientFromEnv(); err == nil {
		t.Error("expected error when ANTHROPIC_API_KEY is unset")
	}

	t.Setenv("ANTHROPIC_API_KEY", "test-from-env")
	c, err := AnthropicClientFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.APIKey != "test-from-env" {
		t.Errorf("APIKey not loaded from env")
	}
	if c.Model != DefaultAnthropicModel {
		t.Errorf("Model = %q", c.Model)
	}

	t.Setenv("AUSPEX_ANTHROPIC_MODEL", "claude-opus-4-7")
	c, err = AnthropicClientFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.Model != "claude-opus-4-7" {
		t.Errorf("env-overridden Model = %q", c.Model)
	}
}
