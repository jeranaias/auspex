package cost

import (
	"context"

	"github.com/thornveil-ai/auspex/internal/llm"
)

// meteredClient wraps any llm.Client and records every completion's token
// usage into a Meter, keyed by the request's EngagementID. Transparent: it
// returns the inner response/error unchanged, so it can be dropped in anywhere
// a client is consumed (Strategist, Mercury, Verifier) without behavior change.
type meteredClient struct {
	inner llm.Client
	meter *Meter
}

// Metered returns inner wrapped so that each Generate call's PromptTokens /
// CompletionTokens are recorded into m. If m is nil, inner is returned
// unchanged (zero-overhead opt-out).
func Metered(inner llm.Client, m *Meter) llm.Client {
	if m == nil || inner == nil {
		return inner
	}
	return &meteredClient{inner: inner, meter: m}
}

func (c *meteredClient) Generate(ctx context.Context, req llm.Request) (*llm.Response, error) {
	resp, err := c.inner.Generate(ctx, req)
	if resp != nil {
		c.meter.Record(req.EngagementID, resp.PromptTokens, resp.CompletionTokens)
	}
	return resp, err
}
