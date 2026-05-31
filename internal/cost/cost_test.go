package cost

import (
	"context"
	"errors"
	"testing"

	"github.com/thornveil-ai/auspex/internal/llm"
)

func TestMeter_PerEngagementAndGlobal(t *testing.T) {
	m := NewMeter()
	m.Record("eng-A", 1000, 500)
	m.Record("eng-A", 2000, 1000)
	m.Record("eng-B", 100, 50)
	m.Record("", 9, 9) // global only

	a := m.EngagementUsage("eng-A")
	if a.Calls != 2 || a.PromptTokens != 3000 || a.CompletionTokens != 1500 {
		t.Fatalf("eng-A usage wrong: %+v", a)
	}
	if got := m.EngagementUsage("eng-B").TotalTokens(); got != 150 {
		t.Errorf("eng-B total tokens = %d, want 150", got)
	}
	g := m.Snapshot().Global
	if g.Calls != 4 || g.PromptTokens != 3109 {
		t.Errorf("global usage wrong: %+v", g)
	}
}

func TestMeter_CostEstimate(t *testing.T) {
	m := NewMeter()
	m.SetPricing(Pricing{PromptUSDPerMTok: 1.0, CompletionUSDPerMTok: 2.0})
	m.Record("eng-A", 1_000_000, 500_000) // 1M prompt @ $1 + 0.5M completion @ $2 = $2.00
	if usd := m.EngagementCostUSD("eng-A"); usd < 1.999 || usd > 2.001 {
		t.Errorf("cost = %v, want ~2.00", usd)
	}
}

func TestMeter_SnapshotSortedByCost(t *testing.T) {
	m := NewMeter()
	m.SetPricing(Pricing{PromptUSDPerMTok: 1.0, CompletionUSDPerMTok: 1.0})
	m.Record("cheap", 10, 10)
	m.Record("expensive", 5_000_000, 0)
	rep := m.Snapshot()
	if len(rep.Engagements) != 2 || rep.Engagements[0].EngagementID != "expensive" {
		t.Fatalf("expected expensive first, got %+v", rep.Engagements)
	}
	if rep.GlobalUSD <= 0 {
		t.Errorf("global USD should be > 0, got %v", rep.GlobalUSD)
	}
}

// fakeClient returns fixed usage and lets us assert pass-through.
type fakeClient struct {
	resp *llm.Response
	err  error
}

func (f fakeClient) Generate(ctx context.Context, req llm.Request) (*llm.Response, error) {
	return f.resp, f.err
}

func TestMetered_RecordsAndPassesThrough(t *testing.T) {
	m := NewMeter()
	inner := fakeClient{resp: &llm.Response{Content: "ok", PromptTokens: 300, CompletionTokens: 120}}
	c := Metered(inner, m)
	resp, err := c.Generate(context.Background(), llm.Request{EngagementID: "eng-X"})
	if err != nil || resp == nil || resp.Content != "ok" {
		t.Fatalf("pass-through broken: resp=%v err=%v", resp, err)
	}
	if u := m.EngagementUsage("eng-X"); u.PromptTokens != 300 || u.CompletionTokens != 120 {
		t.Errorf("usage not recorded: %+v", u)
	}
}

func TestMetered_ErrorStillReturned_NilMeterPassThrough(t *testing.T) {
	// error path: still recorded if resp non-nil? here resp nil + err -> no record, err propagates.
	m := NewMeter()
	inner := fakeClient{err: errors.New("boom")}
	if _, err := Metered(inner, m).Generate(context.Background(), llm.Request{EngagementID: "e"}); err == nil {
		t.Error("error must propagate")
	}
	if m.EngagementUsage("e").Calls != 0 {
		t.Error("nil response must not record a call")
	}
	// nil meter -> inner returned unchanged
	if Metered(inner, nil) == nil {
		t.Error("nil meter should return inner, not nil")
	}
}
