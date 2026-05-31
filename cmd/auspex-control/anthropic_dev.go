//go:build dev_anthropic

package main

import (
	"os"

	"github.com/thornveil-ai/auspex/internal/llm"
)

// maybeAnthropicClient returns an Anthropic-backed agent LLM client when a key
// is supplied via --anthropic-key or the ANTHROPIC_API_KEY environment
// variable. DEV/EVAL ONLY: this file is gated behind the `dev_anthropic` build
// tag so the frontier-API backend can never be present in a production binary.
func maybeAnthropicClient(key, model string) llm.Client {
	if key == "" {
		key = os.Getenv("ANTHROPIC_API_KEY")
	}
	if key == "" {
		return nil
	}
	c := llm.NewAnthropicClient(key)
	if model != "" {
		c.Model = model
	}
	return c
}
