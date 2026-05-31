//go:build !dev_anthropic

package main

import (
	"log"

	"github.com/thornveil-ai/auspex/internal/llm"
)

// maybeAnthropicClient is the production no-op: the Anthropic (frontier-API)
// agent backend is NOT compiled into the default build. auspex's offensive
// path runs exclusively on the open-weights backend (vLLM / rigrun), so the
// shipped binary cannot route the Strategist to a frontier API.
//
// The ANTHROPIC_API_KEY environment variable is deliberately NOT consulted
// here: a stray key in the environment (e.g. from another tool on the host)
// must not be able to silently activate a frontier model. An explicit
// --anthropic-key is logged-and-ignored so the operator is not left guessing.
//
// Rebuild with `-tags dev_anthropic` to enable the Anthropic adapter for
// local development / evaluation only.
func maybeAnthropicClient(key, _ string) llm.Client {
	if key != "" {
		log.Printf("auspex-control: --anthropic-key ignored: the Anthropic frontier backend is not compiled into this build (rebuild with -tags dev_anthropic for dev/eval); using the configured open-weights backend")
	}
	return nil
}
