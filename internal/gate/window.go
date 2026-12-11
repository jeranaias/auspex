package gate

import (
	"fmt"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// EngagementWindowCheck enforces all temporal scope:
//   - effective_start ≤ now ≤ effective_end
//   - now matches test_hours.days
//   - now within test_hours.hours
//   - now NOT in any blackout
//   - if Category=post_exploitation: now NOT in any remediation_freeze
//
// All evaluation happens in the engagement's declared timezone.
type EngagementWindowCheck struct {
	cfg policy.EngagementWindowCheckConfig

	loc *time.Location // resolved from cfg.TestHours.Timezone; falls back to UTC
}

// NewEngagementWindowCheck constructs the check from a compiled config block.
//
// Returns an error if the declared timezone cannot be resolved against the
// system tzdata; the gate refuses to load policies with unresolvable
// timezones rather than silently degrading to UTC.
func NewEngagementWindowCheck(cfg policy.EngagementWindowCheckConfig) (*EngagementWindowCheck, error) {
	loc := time.UTC
	if cfg.TestHours.Timezone != "" {
		l, err := time.LoadLocation(cfg.TestHours.Timezone)
		if err != nil {
			return nil, fmt.Errorf("EngagementWindowCheck: timezone %q not resolvable: %w",
				cfg.TestHours.Timezone, err)
		}
		loc = l
	}
	return &EngagementWindowCheck{cfg: cfg, loc: loc}, nil
}

// Name returns the check identifier.
func (c *EngagementWindowCheck) Name() string { return "EngagementWindowCheck" }

// Evaluate runs all temporal checks in order; returns the first refusal.
func (c *EngagementWindowCheck) Evaluate(req Request) Result {
	now := req.At
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	// 1. Effective window
	if !c.cfg.EffectiveStart.IsZero() && now.Before(c.cfg.EffectiveStart) {
		return c.refuse(now, "OUTSIDE_ENGAGEMENT_WINDOW",
			fmt.Sprintf("now (%s) is before effective_start (%s)",
				now.Format(time.RFC3339), c.cfg.EffectiveStart.Format(time.RFC3339)),
			map[string]any{"effective_start": c.cfg.EffectiveStart})
	}
	if !c.cfg.EffectiveEnd.IsZero() && now.After(c.cfg.EffectiveEnd) {
		return c.refuse(now, "OUTSIDE_ENGAGEMENT_WINDOW",
			fmt.Sprintf("now (%s) is after effective_end (%s)",
				now.Format(time.RFC3339), c.cfg.EffectiveEnd.Format(time.RFC3339)),
			map[string]any{"effective_end": c.cfg.EffectiveEnd})
	}

	// 2. Test hours (in declared timezone)
	local := now.In(c.loc)
	if len(c.cfg.TestHours.Days) > 0 {
		dayName := local.Weekday().String()[:3] // "Mon", "Tue", ...
		if !containsString(c.cfg.TestHours.Days, dayName) {
			return c.refuse(now, "OUTSIDE_TEST_HOURS",
				fmt.Sprintf("day %s not in test_hours.days %v", dayName, c.cfg.TestHours.Days),
				map[string]any{"day": dayName})
		}
	}
	if c.cfg.TestHours.Start != "" && c.cfg.TestHours.End != "" {
		clock := fmt.Sprintf("%02d:%02d", local.Hour(), local.Minute())
		if !inHours(clock, c.cfg.TestHours.Start, c.cfg.TestHours.End) {
			return c.refuse(now, "OUTSIDE_TEST_HOURS",
				fmt.Sprintf("clock %s not in test_hours [%s,%s]",
					clock, c.cfg.TestHours.Start, c.cfg.TestHours.End),
				map[string]any{
					"clock": clock,
					"start": c.cfg.TestHours.Start,
					"end":   c.cfg.TestHours.End,
				})
		}
	}

	// 3. Blackouts
	for _, b := range c.cfg.Blackouts {
		if inRange(now, b.Start, b.End) {
			return c.refuse(now, "BLACKOUT_ACTIVE",
				fmt.Sprintf("now within blackout: %s", b.Reason),
				map[string]any{
					"reason": b.Reason,
					"start":  b.Start,
					"end":    b.End,
				})
		}
	}

	// 4. Remediation freezes (post-ex only)
	if req.Category.IsPostExploitation() {
		for _, f := range c.cfg.RemediationFreezes {
			if inRange(now, f.Start, f.End) {
				return c.refuse(now, "REMEDIATION_FREEZE_ACTIVE",
					fmt.Sprintf("post-ex blocked during remediation freeze: %s", f.Reason),
					map[string]any{
						"reason": f.Reason,
						"start":  f.Start,
						"end":    f.End,
					})
			}
		}
	}

	return Result{
		Decision:    DecisionAllow,
		Reason:      "IN_WINDOW",
		Check:       c.Name(),
		Detail:      map[string]any{"evaluated_at": now},
		EvaluatedAt: now,
	}
}

func (c *EngagementWindowCheck) refuse(at time.Time, reason, msg string, detail map[string]any) Result {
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

// inHours reports whether clock is within [start, end] inclusive.
// Clock strings are HH:MM. Wrap-around (e.g., 22:00..02:00 night shift)
// is supported by detecting end<start.
func inHours(clock, start, end string) bool {
	if start <= end {
		return clock >= start && clock <= end
	}
	// Wraparound across midnight
	return clock >= start || clock <= end
}

func inRange(now, start, end time.Time) bool {
	if start.IsZero() {
		return false
	}
	if now.Before(start) {
		return false
	}
	// End may be zero (open-ended), in which case now ≥ start is enough.
	if end.IsZero() {
		return true
	}
	return !now.After(end)
}

func containsString(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}
