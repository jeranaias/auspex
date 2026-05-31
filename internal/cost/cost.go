// Package cost instruments per-engagement LLM token usage and turns it into a
// defensible dollar estimate. auspex runs an open-weight model on owned GPU, so
// "cost" is an AMORTIZED estimate (GPU depreciation + power per token), not an
// API invoice — but a federal buyer and an internal budget both need a number
// per engagement. Without it, the agent loop's Best-of-N + tree-search +
// replan multiplication (43 steps for zero result, observed live) is invisible.
package cost

import (
	"sort"
	"sync"
)

// Pricing is the amortized cost per million tokens, split prompt/completion
// (prompt and decode have different GPU costs).
type Pricing struct {
	PromptUSDPerMTok     float64
	CompletionUSDPerMTok float64
}

// DefaultLocalPricing is a conservative amortized estimate for the production
// rig (RTX PRO 6000 Blackwell, gemma-4-31b NVFP4). Derived as
// (hourly amortized HW+power) / (tokens/hour throughput); rounded UP so the
// number is never optimistic. Override per-deployment via SetPricing. These
// are deliberately small — local inference is cheap; the point is VISIBILITY
// and relative comparison across engagements, not invoice accuracy.
var DefaultLocalPricing = Pricing{
	PromptUSDPerMTok:     0.04,
	CompletionUSDPerMTok: 0.12,
}

// Usage is accumulated token telemetry for one scope (an engagement, or the
// global total).
type Usage struct {
	Calls            int64 `json:"calls"`
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
}

// TotalTokens is prompt + completion.
func (u Usage) TotalTokens() int64 { return u.PromptTokens + u.CompletionTokens }

// EstimateUSD applies a pricing model to this usage.
func (u Usage) EstimateUSD(p Pricing) float64 {
	return float64(u.PromptTokens)/1e6*p.PromptUSDPerMTok +
		float64(u.CompletionTokens)/1e6*p.CompletionUSDPerMTok
}

// Meter accumulates per-engagement and global LLM usage. Safe for concurrent
// use — the agent loop fans out Best-of-N candidates across goroutines.
type Meter struct {
	mu      sync.Mutex
	pricing Pricing
	global  Usage
	perEng  map[string]*Usage
}

// NewMeter returns a Meter using DefaultLocalPricing.
func NewMeter() *Meter {
	return &Meter{pricing: DefaultLocalPricing, perEng: map[string]*Usage{}}
}

// SetPricing overrides the amortized pricing model (deployment-specific).
func (m *Meter) SetPricing(p Pricing) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pricing = p
}

// Record adds one LLM call's usage to the global total and to the engagement's
// bucket. An empty engagementID records to the global total only.
func (m *Meter) Record(engagementID string, promptTok, completionTok int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.global.Calls++
	m.global.PromptTokens += int64(promptTok)
	m.global.CompletionTokens += int64(completionTok)
	if engagementID == "" {
		return
	}
	u := m.perEng[engagementID]
	if u == nil {
		u = &Usage{}
		m.perEng[engagementID] = u
	}
	u.Calls++
	u.PromptTokens += int64(promptTok)
	u.CompletionTokens += int64(completionTok)
}

// EngagementUsage returns the accumulated usage for one engagement.
func (m *Meter) EngagementUsage(engagementID string) Usage {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u := m.perEng[engagementID]; u != nil {
		return *u
	}
	return Usage{}
}

// EngagementCostUSD is the amortized dollar estimate for one engagement.
func (m *Meter) EngagementCostUSD(engagementID string) float64 {
	m.mu.Lock()
	p := m.pricing
	var u Usage
	if e := m.perEng[engagementID]; e != nil {
		u = *e
	}
	m.mu.Unlock()
	return u.EstimateUSD(p)
}

// Report is a point-in-time snapshot for surfacing (UI / /v1 endpoint / logs).
type Report struct {
	Pricing     Pricing            `json:"pricing"`
	Global      Usage              `json:"global"`
	GlobalUSD   float64            `json:"global_usd"`
	Engagements []EngagementReport `json:"engagements"`
}

// EngagementReport is per-engagement usage + cost, sorted most-expensive first.
type EngagementReport struct {
	EngagementID string  `json:"engagement_id"`
	Usage        Usage   `json:"usage"`
	USD          float64 `json:"usd"`
}

// Snapshot returns the full report, engagements sorted by cost descending.
func (m *Meter) Snapshot() Report {
	m.mu.Lock()
	defer m.mu.Unlock()
	rep := Report{Pricing: m.pricing, Global: m.global, GlobalUSD: m.global.EstimateUSD(m.pricing)}
	for id, u := range m.perEng {
		rep.Engagements = append(rep.Engagements, EngagementReport{
			EngagementID: id, Usage: *u, USD: u.EstimateUSD(m.pricing),
		})
	}
	sort.Slice(rep.Engagements, func(i, j int) bool {
		return rep.Engagements[i].USD > rep.Engagements[j].USD
	})
	return rep
}
