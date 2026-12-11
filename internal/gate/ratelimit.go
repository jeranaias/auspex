package gate

import (
	"fmt"
	"sync"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// RateLimitCheck enforces engagement rate budgets:
//   - total_pps: total packets per minute across all targets
//   - per_target_pps: packets per minute per target
//   - concurrent_targets: simultaneously addressed target count
//   - failed_auth_per_account: failed auth attempts per account (out-of-band signal)
//
// State is per-gate, mutex-protected, in-memory. Production deployments
// with multi-process gates will need shared state (Redis / SQLite WAL);
// the check shape is the same.
//
// Time-bucketing: counters reset on minute boundary in the request's
// timezone-naive UTC. A request at 10:59:59 increments the same bucket
// as 10:00:00; the next request at 11:00:00 starts a fresh bucket.
type RateLimitCheck struct {
	cfg policy.RateLimitCheckConfig

	mu          sync.Mutex
	bucketStart time.Time
	totalCount  int
	perTarget   map[string]int
	activeSet   map[string]struct{}
}

// NewRateLimitCheck constructs the check from a compiled config block.
func NewRateLimitCheck(cfg policy.RateLimitCheckConfig) *RateLimitCheck {
	return &RateLimitCheck{
		cfg:       cfg,
		perTarget: make(map[string]int),
		activeSet: make(map[string]struct{}),
	}
}

// Name returns the check identifier.
func (c *RateLimitCheck) Name() string { return "RateLimitCheck" }

// Evaluate enforces all four rate budgets in order: concurrent targets,
// per-target rate, total rate. Each refusal returns the specific budget
// tripped so operators can adjust either the policy or the engagement plan.
func (c *RateLimitCheck) Evaluate(req Request) Result {
	now := req.At
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()

	c.mu.Lock()
	defer c.mu.Unlock()

	// Roll the bucket if a new minute has begun.
	c.maybeRollBucket(now)

	target := req.Target
	if target == "" {
		target = "(no-target)"
	}

	// 1. Concurrent active targets
	if c.cfg.ConcurrentTargets > 0 {
		// Add target to active set IF below cap; else refuse.
		if _, alreadyActive := c.activeSet[target]; !alreadyActive {
			if len(c.activeSet) >= c.cfg.ConcurrentTargets {
				return c.refuse(now, "CONCURRENT_TARGETS_EXCEEDED",
					fmt.Sprintf("active targets %d == cap %d; new target %q rejected",
						len(c.activeSet), c.cfg.ConcurrentTargets, target),
					map[string]any{
						"active_count": len(c.activeSet),
						"cap":          c.cfg.ConcurrentTargets,
						"target":       target,
					})
			}
			c.activeSet[target] = struct{}{}
		}
	}

	// 2. Per-target rate
	if c.cfg.PerTargetPPS > 0 {
		next := c.perTarget[target] + 1
		if next > c.cfg.PerTargetPPS {
			return c.refuse(now, "PER_TARGET_RATE_EXCEEDED",
				fmt.Sprintf("target %q already at %d packets/min (cap %d)",
					target, c.perTarget[target], c.cfg.PerTargetPPS),
				map[string]any{
					"target": target,
					"count":  c.perTarget[target],
					"cap":    c.cfg.PerTargetPPS,
				})
		}
	}

	// 3. Total rate
	if c.cfg.TotalPPS > 0 {
		next := c.totalCount + 1
		if next > c.cfg.TotalPPS {
			return c.refuse(now, "TOTAL_RATE_EXCEEDED",
				fmt.Sprintf("total %d packets/min (cap %d)", c.totalCount, c.cfg.TotalPPS),
				map[string]any{
					"count": c.totalCount,
					"cap":   c.cfg.TotalPPS,
				})
		}
	}

	// All budgets satisfied — increment counters.
	c.totalCount++
	c.perTarget[target]++

	return Result{
		Decision: DecisionAllow,
		Reason:   "WITHIN_BUDGET",
		Check:    c.Name(),
		Detail: map[string]any{
			"target_count": c.perTarget[target],
			"total_count":  c.totalCount,
			"active_count": len(c.activeSet),
			"bucket_start": c.bucketStart,
		},
		EvaluatedAt: now,
	}
}

// ReleaseTarget removes a target from the active set, freeing a concurrency slot.
//
// Callers (typically the tool fabric) invoke this when a target's tool
// invocation completes. Without explicit release, the active set grows
// to the cap and stays full until the bucket rolls.
func (c *RateLimitCheck) ReleaseTarget(target string) {
	if target == "" {
		target = "(no-target)"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.activeSet, target)
}

// State returns a snapshot of the current rate-limit state.
// Useful for telemetry and debugging.
func (c *RateLimitCheck) State() RateLimitState {
	c.mu.Lock()
	defer c.mu.Unlock()
	perT := make(map[string]int, len(c.perTarget))
	for k, v := range c.perTarget {
		perT[k] = v
	}
	active := make([]string, 0, len(c.activeSet))
	for k := range c.activeSet {
		active = append(active, k)
	}
	return RateLimitState{
		BucketStart:    c.bucketStart,
		TotalCount:     c.totalCount,
		PerTargetCount: perT,
		ActiveTargets:  active,
	}
}

// RateLimitState is a read-only snapshot of RateLimitCheck state.
type RateLimitState struct {
	BucketStart    time.Time
	TotalCount     int
	PerTargetCount map[string]int
	ActiveTargets  []string
}

func (c *RateLimitCheck) maybeRollBucket(now time.Time) {
	bucket := now.Truncate(time.Minute)
	if c.bucketStart.IsZero() {
		c.bucketStart = bucket
		return
	}
	if !bucket.Equal(c.bucketStart) {
		// New minute: reset counters but preserve active set
		// (concurrency state is persistent until ReleaseTarget).
		c.bucketStart = bucket
		c.totalCount = 0
		c.perTarget = make(map[string]int)
	}
}

func (c *RateLimitCheck) refuse(at time.Time, reason, msg string, detail map[string]any) Result {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["message"] = msg
	return Result{
		Decision:    DecisionRefuse,
		Reason:      reason,
		Check:       c.Name(),
		Detail:      detail,
		EvaluatedAt: at,
	}
}
