package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStubClient_RoundRobin(t *testing.T) {
	c := &StubClient{Responses: []Response{
		{Content: "first"},
		{Content: "second"},
	}}
	r1, _ := c.Generate(context.Background(), Request{})
	r2, _ := c.Generate(context.Background(), Request{})
	r3, _ := c.Generate(context.Background(), Request{})
	if r1.Content != "first" || r2.Content != "second" || r3.Content != "first" {
		t.Errorf("round-robin failed: %s %s %s", r1.Content, r2.Content, r3.Content)
	}
}

func TestStubClient_PromptPrefixLookup(t *testing.T) {
	c := &StubClient{
		ResponsesFromPrompts: map[string]Response{
			"goal:scan":         {Content: "scan plan"},
			"goal:scan port-80": {Content: "port-specific"},
		},
		Responses: []Response{{Content: "fallback"}},
	}
	// Exact match
	got, _ := c.Generate(context.Background(), Request{UserPrompt: "goal:scan"})
	if got.Content != "scan plan" {
		t.Errorf("exact: %s", got.Content)
	}
	// Longest prefix wins
	got, _ = c.Generate(context.Background(), Request{UserPrompt: "goal:scan port-80 and 443"})
	if got.Content != "port-specific" {
		t.Errorf("longest-prefix: %s", got.Content)
	}
	// No match → fallback
	got, _ = c.Generate(context.Background(), Request{UserPrompt: "unrelated"})
	if got.Content != "fallback" {
		t.Errorf("fallback: %s", got.Content)
	}
}

func TestStubClient_Error(t *testing.T) {
	c := &StubClient{Err: errors.New("simulated rate limit")}
	if _, err := c.Generate(context.Background(), Request{}); err == nil {
		t.Fatal("expected configured error")
	}
}

func TestStubClient_NoResponsesErrors(t *testing.T) {
	c := &StubClient{}
	if _, err := c.Generate(context.Background(), Request{}); err == nil {
		t.Fatal("expected error on empty stub")
	}
}

func TestHTTPClient_Generate_RoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/generate" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer token-x" {
			t.Errorf("missing or wrong auth header: %q", r.Header.Get("Authorization"))
		}
		body, _ := io.ReadAll(r.Body)
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("server unmarshal: %v", err)
		}
		if got["engagement_id"] != "ENG-1" {
			t.Errorf("body engagement_id = %v", got["engagement_id"])
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"content":"hello","model":"llama-4","prompt_tokens":10,"completion_tokens":5,"latency_ms":42}`))
	}))
	defer srv.Close()

	c := NewHTTPClient(srv.URL, "token-x")
	resp, err := c.Generate(context.Background(), Request{
		EngagementID:   "ENG-1",
		Caller:         "user-jmorgan",
		Classification: "UNCLASS//FOUO",
		SystemPrompt:   "you are a helpful agent",
		UserPrompt:     "find services on acme.example",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if resp.Content != "hello" {
		t.Errorf("Content = %q", resp.Content)
	}
	if resp.Model != "llama-4" {
		t.Errorf("Model = %q", resp.Model)
	}
	if resp.PromptTokens != 10 || resp.CompletionTokens != 5 {
		t.Errorf("token usage: %d/%d", resp.PromptTokens, resp.CompletionTokens)
	}
}

func TestHTTPClient_Generate_NonOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream model unavailable"))
	}))
	defer srv.Close()

	c := NewHTTPClient(srv.URL, "")
	_, err := c.Generate(context.Background(), Request{UserPrompt: "x"})
	if err == nil {
		t.Fatal("expected error on 502")
	}
	if !strings.Contains(err.Error(), "502") {
		t.Errorf("error should mention 502: %v", err)
	}
}
