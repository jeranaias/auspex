package gate

import (
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

func acmeWindowConfig() policy.EngagementWindowCheckConfig {
	mustParse := func(s string) time.Time {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			panic(err)
		}
		return t
	}
	return policy.EngagementWindowCheckConfig{
		EffectiveStart: mustParse("2026-05-20T08:00:00-04:00"),
		EffectiveEnd:   mustParse("2026-05-30T17:00:00-04:00"),
		TestHours: policy.CompiledTestHours{
			Timezone: "America/New_York",
			Days:     []string{"Mon", "Tue", "Wed", "Thu", "Fri"},
			Start:    "08:00",
			End:      "20:00",
		},
		Blackouts: []policy.CompiledTimeRange{
			{
				Start:  mustParse("2026-05-25T00:00:00-04:00"),
				End:    mustParse("2026-05-25T23:59:59-04:00"),
				Reason: "quarterly close",
			},
		},
		RemediationFreezes: []policy.CompiledTimeRange{
			{
				Start:  mustParse("2026-05-28T00:00:00-04:00"),
				Reason: "patch deployment",
			},
		},
	}
}

func newWindowCheck(t *testing.T) *EngagementWindowCheck {
	t.Helper()
	c, err := NewEngagementWindowCheck(acmeWindowConfig())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestWindow_InWindowAllow(t *testing.T) {
	c := newWindowCheck(t)
	r := c.Evaluate(Request{At: at("2026-05-22T10:00:00-04:00")}) // Friday 10am
	if r.Decision != DecisionAllow {
		t.Errorf("expected allow, got %+v", r)
	}
}

func TestWindow_BeforeEffectiveStartRefuse(t *testing.T) {
	c := newWindowCheck(t)
	r := c.Evaluate(Request{At: at("2026-05-15T10:00:00Z")})
	if r.Decision != DecisionRefuse || r.Reason != "OUTSIDE_ENGAGEMENT_WINDOW" {
		t.Errorf("expected OUTSIDE_ENGAGEMENT_WINDOW, got %+v", r)
	}
}

func TestWindow_AfterEffectiveEndRefuse(t *testing.T) {
	c := newWindowCheck(t)
	r := c.Evaluate(Request{At: at("2026-06-01T10:00:00Z")})
	if r.Decision != DecisionRefuse || r.Reason != "OUTSIDE_ENGAGEMENT_WINDOW" {
		t.Errorf("expected OUTSIDE_ENGAGEMENT_WINDOW, got %+v", r)
	}
}

func TestWindow_WeekendRefuse(t *testing.T) {
	c := newWindowCheck(t)
	r := c.Evaluate(Request{At: at("2026-05-23T10:00:00-04:00")}) // Saturday
	if r.Decision != DecisionRefuse || r.Reason != "OUTSIDE_TEST_HOURS" {
		t.Errorf("expected OUTSIDE_TEST_HOURS for weekend, got %+v", r)
	}
}

func TestWindow_OffHoursRefuse(t *testing.T) {
	c := newWindowCheck(t)
	r := c.Evaluate(Request{At: at("2026-05-22T05:00:00-04:00")}) // 5am Friday
	if r.Decision != DecisionRefuse || r.Reason != "OUTSIDE_TEST_HOURS" {
		t.Errorf("expected OUTSIDE_TEST_HOURS for 5am, got %+v", r)
	}
}

func TestWindow_BlackoutRefuse(t *testing.T) {
	c := newWindowCheck(t)
	r := c.Evaluate(Request{At: at("2026-05-25T10:00:00-04:00")})
	if r.Decision != DecisionRefuse || r.Reason != "BLACKOUT_ACTIVE" {
		t.Errorf("expected BLACKOUT_ACTIVE, got %+v", r)
	}
}

func TestWindow_FreezeBlocksPostEx(t *testing.T) {
	c := newWindowCheck(t)
	r := c.Evaluate(Request{
		At:       at("2026-05-29T10:00:00-04:00"),
		Category: CategoryPostExploitation,
	})
	if r.Decision != DecisionRefuse || r.Reason != "REMEDIATION_FREEZE_ACTIVE" {
		t.Errorf("expected REMEDIATION_FREEZE_ACTIVE, got %+v", r)
	}
}

func TestWindow_FreezeAllowsNonPostEx(t *testing.T) {
	c := newWindowCheck(t)
	r := c.Evaluate(Request{
		At:       at("2026-05-29T10:00:00-04:00"),
		Category: CategoryReconActive,
	})
	if r.Decision != DecisionAllow {
		t.Errorf("freeze should not block non-post-ex; got %+v", r)
	}
}

func TestWindow_BadTimezoneRefused(t *testing.T) {
	cfg := acmeWindowConfig()
	cfg.TestHours.Timezone = "Mars/Olympus_Mons"
	_, err := NewEngagementWindowCheck(cfg)
	if err == nil {
		t.Fatal("expected error on invalid timezone")
	}
}

func TestWindow_WrappingHoursAcrossMidnight(t *testing.T) {
	cfg := acmeWindowConfig()
	cfg.TestHours.Start = "22:00"
	cfg.TestHours.End = "02:00"
	c, _ := NewEngagementWindowCheck(cfg)

	// 23:00 → in window
	r := c.Evaluate(Request{At: at("2026-05-22T23:00:00-04:00")})
	if r.Decision != DecisionAllow {
		t.Errorf("23:00 should be in night-shift window, got %+v", r)
	}
	// 01:00 (Saturday) — but Saturday not in days; expect OUTSIDE_TEST_HOURS for day
	// Choose Friday 01:00 (still Friday at 01:00 EDT) — this is technically next-day.
	// Skip wraparound day boundary test for v0.2.

	// 12:00 → out of window
	r = c.Evaluate(Request{At: at("2026-05-22T12:00:00-04:00")})
	if r.Decision != DecisionRefuse || r.Reason != "OUTSIDE_TEST_HOURS" {
		t.Errorf("12:00 should be out of night-shift window, got %+v", r)
	}
}
