package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeVLLMAPI(t *testing.T, want func(req map[string]any), respBody string, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "wrong path", http.StatusNotFound)
			return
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

func TestVLLMClient_Generate_HappyPath(t *testing.T) {
	resp := `{
		"id":"chatcmpl-x",
		"object":"chat.completion",
		"model":"gemma-4-31b-it",
		"choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":12,"completion_tokens":2,"total_tokens":14}
	}`
	srv := fakeVLLMAPI(t, func(req map[string]any) {
		if req["model"] != "gemma-4-31b-it" {
			t.Errorf("model=%v", req["model"])
		}
		msgs, ok := req["messages"].([]any)
		if !ok || len(msgs) != 2 {
			t.Errorf("messages shape wrong: %v", req["messages"])
		}
	}, resp, http.StatusOK)
	defer srv.Close()

	c := NewVLLMClient(srv.URL)
	out, err := c.Generate(context.Background(), Request{
		SystemPrompt: "be brief",
		UserPrompt:   "ping",
		Temperature:  0,
		MaxTokens:    8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Content != "OK" {
		t.Errorf("Content=%q", out.Content)
	}
	if out.Model != "gemma-4-31b-it" {
		t.Errorf("Model=%q", out.Model)
	}
	if out.PromptTokens != 12 || out.CompletionTokens != 2 {
		t.Errorf("usage = (%d, %d)", out.PromptTokens, out.CompletionTokens)
	}
}

func TestVLLMClient_Generate_GrammarPassthrough(t *testing.T) {
	srv := fakeVLLMAPI(t, func(req map[string]any) {
		// guided_grammar is sent at the TOP LEVEL of the request body:
		// vLLM's OpenAI server reads guided-decoding params there. A
		// nested extra_body is an openai-python client convention the raw
		// server silently ignores, so posting it there would NOT enforce
		// the grammar (this was the Nemotron tool-calling bug).
		grammar, ok := req["guided_grammar"].(string)
		if !ok {
			t.Fatalf("top-level guided_grammar not present/string: %v", req)
		}
		if !strings.Contains(grammar, "root ::=") {
			t.Errorf("grammar missing root rule: %q", grammar[:min(80, len(grammar))])
		}
	},
		`{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"{}"}}],"usage":{}}`,
		http.StatusOK)
	defer srv.Close()

	c := NewVLLMClient(srv.URL)
	_, err := c.Generate(context.Background(), Request{
		SystemPrompt: "plan",
		UserPrompt:   "go",
		JSONSchema:   json.RawMessage(`{"type":"object","required":["steps"],"properties":{"steps":{"type":"array","items":{"type":"string"}}}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestVLLMClient_Generate_GrammarDisabled(t *testing.T) {
	srv := fakeVLLMAPI(t, func(req map[string]any) {
		if _, ok := req["guided_grammar"]; ok {
			t.Errorf("guided_grammar should NOT be present when grammar disabled")
		}
	},
		`{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"{}"}}],"usage":{}}`,
		http.StatusOK)
	defer srv.Close()

	c := NewVLLMClient(srv.URL)
	c.EnableGrammar = false
	_, err := c.Generate(context.Background(), Request{
		UserPrompt: "x",
		JSONSchema: json.RawMessage(`{"type":"object"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestVLLMClient_Generate_ReasoningMode(t *testing.T) {
	srv := fakeVLLMAPI(t, func(req map[string]any) {
		ctk, ok := req["chat_template_kwargs"].(map[string]any)
		if !ok {
			t.Fatalf("chat_template_kwargs missing in reasoning mode: %v", req)
		}
		if ctk["enable_thinking"] != true {
			t.Errorf("enable_thinking=%v, want true", ctk["enable_thinking"])
		}
		if ctk["reasoning_budget"] != float64(2048) {
			t.Errorf("reasoning_budget=%v, want 2048", ctk["reasoning_budget"])
		}
		// guided_grammar MUST be skipped in reasoning mode even with a schema.
		if _, ok := req["guided_grammar"]; ok {
			t.Error("guided_grammar must be skipped when ReasoningBudget > 0")
		}
		// max_tokens must be raised for <think> headroom (budget + plan room).
		if mt, _ := req["max_tokens"].(float64); mt < 4096 {
			t.Errorf("max_tokens=%v, want >= 4096 (budget+2048)", mt)
		}
	},
		`{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"<think>reason</think>{}"}}],"usage":{}}`,
		http.StatusOK)
	defer srv.Close()

	c := NewVLLMClient(srv.URL)
	_, err := c.Generate(context.Background(), Request{
		UserPrompt:      "go",
		JSONSchema:      json.RawMessage(`{"type":"object","required":["steps"]}`),
		ReasoningBudget: 2048,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestVLLMClient_Generate_NonOK(t *testing.T) {
	srv := fakeVLLMAPI(t, nil, `{"error":"bad request"}`, http.StatusBadRequest)
	defer srv.Close()

	c := NewVLLMClient(srv.URL)
	_, err := c.Generate(context.Background(), Request{UserPrompt: "x"})
	if err == nil {
		t.Fatal("expected error on 400")
	}
}

func TestVLLMClient_Generate_RequiresBaseURL(t *testing.T) {
	c := &VLLMClient{}
	_, err := c.Generate(context.Background(), Request{UserPrompt: "x"})
	if err == nil {
		t.Fatal("expected error on missing BaseURL")
	}
}

func TestVLLMClient_Generate_AuthToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Errorf("missing/wrong Authorization header")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"x","model":"m","choices":[{"message":{"content":"OK"}}],"usage":{}}`))
	}))
	defer srv.Close()

	c := NewVLLMClient(srv.URL)
	c.AuthToken = "secret"
	_, err := c.Generate(context.Background(), Request{UserPrompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
}

func TestVLLMClientFromEnv(t *testing.T) {
	t.Setenv("AUSPEX_LLM_ENDPOINT", "")
	if _, err := VLLMClientFromEnv(); err == nil {
		t.Error("expected error when AUSPEX_LLM_ENDPOINT unset")
	}

	t.Setenv("AUSPEX_LLM_ENDPOINT", "http://example.test:8000")
	t.Setenv("AUSPEX_LLM_MODEL", "gemma-4-31b-abliterated")
	t.Setenv("AUSPEX_LLM_TOKEN", "tok")
	c, err := VLLMClientFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "http://example.test:8000" {
		t.Errorf("BaseURL=%q", c.BaseURL)
	}
	if c.Model != "gemma-4-31b-abliterated" {
		t.Errorf("Model=%q", c.Model)
	}
	if c.AuthToken != "tok" {
		t.Errorf("AuthToken=%q", c.AuthToken)
	}
}

func TestNewVLLMClient_Defaults(t *testing.T) {
	c := NewVLLMClient("http://x/")
	if c.BaseURL != "http://x" {
		t.Errorf("BaseURL trailing slash not trimmed: %q", c.BaseURL)
	}
	if c.Model != DefaultVLLMModel {
		t.Errorf("default Model=%q", c.Model)
	}
	if !c.EnableGrammar {
		t.Errorf("EnableGrammar default should be true")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
