//go:build !dev_anthropic

package main

import (
	"fmt"

	"github.com/thornveil-ai/auspex/internal/agent"
)

// newAnthropicStrategist is the production no-op: the Anthropic frontier
// backend is excluded from default builds. Use `vllm` or `stub` mode, or
// rebuild with `-tags dev_anthropic` for the frontier adapter (dev/eval only).
func newAnthropicStrategist() (agent.Agent, string, error) {
	return nil, "", fmt.Errorf("anthropic mode is dev-only; rebuild with -tags dev_anthropic (production runs on the open-weights backend: use mode 'vllm')")
}
