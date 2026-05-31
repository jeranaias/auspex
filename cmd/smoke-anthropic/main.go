//go:build dev_anthropic

// Command smoke-anthropic runs a single small Anthropic Messages
// API call to validate the adapter works against the real API.
//
// One-shot dev tool. Reads ANTHROPIC_API_KEY from env. ~50 tokens
// total cost. Not intended to run in CI.
//
//	export ANTHROPIC_API_KEY=$(cat ~/.auspex/anthropic.env | cut -d= -f2)
//	go run ./cmd/smoke-anthropic/
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/thornveil-ai/auspex/internal/llm"
)

func main() {
	c, err := llm.AnthropicClientFromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		fmt.Fprintln(os.Stderr, "Hint: source ~/.auspex/anthropic.env or set ANTHROPIC_API_KEY")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fmt.Printf("smoke-anthropic :: model=%s base=%s\n", c.Model, c.BaseURL)
	startedAt := time.Now()
	resp, err := c.Generate(ctx, llm.Request{
		EngagementID: "smoke-test",
		SystemPrompt: "You are auspex/strategist. Reply with exactly the literal word OK and nothing else.",
		UserPrompt:   "ping",
		Temperature:  0,
		MaxTokens:    8,
	})
	elapsed := time.Since(startedAt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("response : %q\n", resp.Content)
	fmt.Printf("model    : %s\n", resp.Model)
	fmt.Printf("tokens   : in=%d out=%d\n", resp.PromptTokens, resp.CompletionTokens)
	fmt.Printf("latency  : %v\n", elapsed)
	fmt.Println("\n[smoke OK]")
}
