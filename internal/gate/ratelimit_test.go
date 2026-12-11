package gate

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

func smallRateConfig() policy.RateLimitCheckConfig {
	return policy.RateLimitCheckConfig{
		TotalPPS:          5,
		PerTargetPPS:      3,
		ConcurrentTargets: 2,
	}
}

func TestRateLimit_WithinBudgetAllow(t *testing.T) {
	c := NewRateLimitCheck(smallRateConfig())
	r := c.Evaluate(Request{Target: "10.0.0.1", At: at("2026-05-22T10:00:00-04:00")})
	if r.Decision != DecisionAllow {
		t.Errorf("first request should allow, got %+v", r)
	}
}

func TestRateLimit_PerTargetExceeded(t *testing.T) {
	c := NewRateLimitCheck(smallRateConfig())
	now := at("2026-05-22T10:00:00-04:00")
	for i := 0; i < 3; i++ {
		c.Evaluate(Request{Target: "10.0.0.1", At: now})
	}
	r := c.Evaluate(Request{Target: "10.0.0.1", At: now})
	if r.Decision != DecisionRefuse || r.Reason != "PER_TARGET_RATE_EXCEEDED" {
		t.Errorf("expected PER_TARGET_RATE_EXCEEDED at request 4, got %+v", r)
	}
}

func TestRateLimit_TotalExceeded(t *testing.T) {
	// High concurrent cap so we hit total-rate cap first, not concurrent-targets cap.
	c := NewRateLimitCheck(policy.RateLimitCheckConfig{
		TotalPPS:          5,
		PerTargetPPS:      100,
		ConcurrentTargets: 100,
	})
	now := at("2026-05-22T10:00:00-04:00")
	// Different targets, all admittable up to total cap
	for i := 0; i < 5; i++ {
		c.Evaluate(Request{Target: fmt.Sprintf("10.0.0.%d", i+1), At: now})
	}
	// Cap is 5; 6th request should refuse with TOTAL_RATE_EXCEEDED
	r := c.Evaluate(Request{Target: "10.0.0.99", At: now})
	if r.Decision != DecisionRefuse || r.Reason != "TOTAL_RATE_EXCEEDED" {
		t.Errorf("expected TOTAL_RATE_EXCEEDED at request 6, got %+v", r)
	}
}

func TestRateLimit_ConcurrentTargetsExceeded(t *testing.T) {
	c := NewRateLimitCheck(smallRateConfig())
	now := at("2026-05-22T10:00:00-04:00")
	c.Evaluate(Request{Target: "10.0.0.1", At: now})
	c.Evaluate(Request{Target: "10.0.0.2", At: now})
	r := c.Evaluate(Request{Target: "10.0.0.3", At: now})
	if r.Decision != DecisionRefuse || r.Reason != "CONCURRENT_TARGETS_EXCEEDED" {
		t.Errorf("expected CONCURRENT_TARGETS_EXCEEDED at 3rd target, got %+v", r)
	}
}

func TestRateLimit_ReleaseFreesConcurrentSlot(t *testing.T) {
	c := NewRateLimitCheck(smallRateConfig())
	now := at("2026-05-22T10:00:00-04:00")
	c.Evaluate(Request{Target: "10.0.0.1", At: now})
	c.Evaluate(Request{Target: "10.0.0.2", At: now})

	// Release first; third target should now be admittable
	c.ReleaseTarget("10.0.0.1")

	r := c.Evaluate(Request{Target: "10.0.0.3", At: now})
	if r.Decision != DecisionAllow {
		t.Errorf("after release, third target should allow; got %+v", r)
	}
}

func TestRateLimit_BucketResetsOnMinuteBoundary(t *testing.T) {
	c := NewRateLimitCheck(smallRateConfig())

	// Fill the per-target budget at 10:00
	for i := 0; i < 3; i++ {
		c.Evaluate(Request{Target: "10.0.0.1", At: at("2026-05-22T10:00:00-04:00")})
	}

	// Same target at 10:01 starts a fresh bucket
	r := c.Evaluate(Request{Target: "10.0.0.1", At: at("2026-05-22T10:01:00-04:00")})
	if r.Decision != DecisionAllow {
		t.Errorf("bucket should reset at minute boundary, got %+v", r)
	}
}

func TestRateLimit_StateSnapshot(t *testing.T) {
	c := NewRateLimitCheck(smallRateConfig())
	now := at("2026-05-22T10:00:00-04:00")
	c.Evaluate(Request{Target: "10.0.0.1", At: now})
	c.Evaluate(Request{Target: "10.0.0.2", At: now})

	s := c.State()
	if s.TotalCount != 2 {
		t.Errorf("TotalCount: got %d, want 2", s.TotalCount)
	}
	if len(s.ActiveTargets) != 2 {
		t.Errorf("ActiveTargets: got %d, want 2", len(s.ActiveTargets))
	}
	if s.PerTargetCount["10.0.0.1"] != 1 {
		t.Errorf("PerTargetCount[10.0.0.1]: got %d, want 1", s.PerTargetCount["10.0.0.1"])
	}
}

func TestRateLimit_ConcurrentEvaluation(t *testing.T) {
	c := NewRateLimitCheck(policy.RateLimitCheckConfig{
		TotalPPS:          1000,
		PerTargetPPS:      1000,
		ConcurrentTargets: 100,
	})
	now := at("2026-05-22T10:00:00-04:00")

	const goroutines = 50
	const perGoroutine = 10
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		g := g
		go func() {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				c.Evaluate(Request{
					Target: fmt.Sprintf("10.0.0.%d", g),
					At:     now,
				})
			}
		}()
	}
	wg.Wait()

	s := c.State()
	expected := goroutines * perGoroutine
	if s.TotalCount != expected {
		t.Errorf("TotalCount under concurrency: got %d, want %d", s.TotalCount, expected)
	}
}

func TestRateLimit_NoCapsAllowAlways(t *testing.T) {
	c := NewRateLimitCheck(policy.RateLimitCheckConfig{
		// All zero — no enforcement
	})
	now := at("2026-05-22T10:00:00-04:00")
	for i := 0; i < 1000; i++ {
		r := c.Evaluate(Request{Target: "10.0.0.1", At: now})
		if r.Decision != DecisionAllow {
			t.Fatalf("zero-cap config should allow always, refused at %d: %+v", i, r)
		}
	}
}

func TestRateLimit_DurationOverlapsBucket(t *testing.T) {
	c := NewRateLimitCheck(smallRateConfig())
	// 10:00:30 should be in same bucket as 10:00:00
	c.Evaluate(Request{Target: "10.0.0.1", At: at("2026-05-22T10:00:00-04:00")})
	c.Evaluate(Request{Target: "10.0.0.1", At: at("2026-05-22T10:00:30-04:00")})
	c.Evaluate(Request{Target: "10.0.0.1", At: at("2026-05-22T10:00:59-04:00")})
	r := c.Evaluate(Request{Target: "10.0.0.1", At: at("2026-05-22T10:00:59-04:00")})
	if r.Decision != DecisionRefuse || r.Reason != "PER_TARGET_RATE_EXCEEDED" {
		t.Errorf("4th request in same minute should refuse, got %+v", r)
	}
}

// time-related helper — duplicate of one in window_test.go but local
// to avoid import cycle if files reorganize.
var _ = time.Now
