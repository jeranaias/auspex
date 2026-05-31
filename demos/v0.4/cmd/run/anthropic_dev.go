//go:build dev_anthropic

package main

import (
	"fmt"

	"github.com/thornveil-ai/auspex/internal/agent"
	"github.com/thornveil-ai/auspex/internal/llm"
)

// newAnthropicStrategist builds a Strategist backed by the Anthropic frontier
// API. DEV/EVAL ONLY — gated behind the `dev_anthropic` build tag so the
// frontier backend is never present in a production build.
func newAnthropicStrategist() (agent.Agent, string, error) {
	c, err := llm.AnthropicClientFromEnv()
	if err != nil {
		return nil, "", fmt.Errorf("anthropic init: %w (set ANTHROPIC_API_KEY)", err)
	}
	return &agent.Strategist{
			Client:         c,
			AvailableTools: []string{"synthetic_recon", "tcp_portscan", "httpx"},
			MaxSteps:       6,
		},
		fmt.Sprintf("anthropic://%s (LIVE; expect ~$0.01-0.10 cost)", c.Model),
		nil
}
