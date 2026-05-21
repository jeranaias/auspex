package gate

import (
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

func TestAmendmentInFlight_NoAmendmentAllows(t *testing.T) {
	c := NewAmendmentInFlightCheck(policy.AmendmentInFlightCheckConfig{})
	res := c.Evaluate(Request{
		AmendmentPending: false,
		At:               time.Now(),
	})
	if res.Decision != DecisionAllow || res.Reason != "NO_AMENDMENT_IN_FLIGHT" {
		t.Errorf("expected allow/NO_AMENDMENT_IN_FLIGHT, got %s/%s", res.Decision, res.Reason)
	}
}

func TestAmendmentInFlight_DuringPendingRefuses(t *testing.T) {
	c := NewAmendmentInFlightCheck(policy.AmendmentInFlightCheckConfig{})
	proposed := time.Date(2026, 5, 17, 12, 0, 0, 0, time.UTC)
	res := c.Evaluate(Request{
		AmendmentPending:    true,
		AmendmentProposedAt: proposed,
		At:                  proposed.Add(5 * time.Minute), // after proposal
	})
	if res.Decision != DecisionRefuse {
		t.Fatalf("expected refuse, got %s", res.Decision)
	}
	if res.Reason != "AMENDMENT_IN_FLIGHT" {
		t.Errorf("Reason = %q, want AMENDMENT_IN_FLIGHT", res.Reason)
	}
}

func TestAmendmentInFlight_PreProposalRequestGrandfathered(t *testing.T) {
	c := NewAmendmentInFlightCheck(policy.AmendmentInFlightCheckConfig{})
	proposed := time.Date(2026, 5, 17, 12, 0, 0, 0, time.UTC)
	res := c.Evaluate(Request{
		AmendmentPending:    true,
		AmendmentProposedAt: proposed,
		At:                  proposed.Add(-5 * time.Minute), // before proposal
	})
	if res.Decision != DecisionAllow {
		t.Fatalf("expected allow (grandfathered), got %s (%s)", res.Decision, res.Reason)
	}
	if res.Reason != "GRANDFATHERED_PRE_PROPOSAL" {
		t.Errorf("Reason = %q, want GRANDFATHERED_PRE_PROPOSAL", res.Reason)
	}
}

func TestAmendmentInFlight_RaceTimestampRefuses(t *testing.T) {
	// A request whose timestamp exactly equals the proposal time
	// must NOT be grandfathered — the request is racing the proposal
	// and we refuse on the conservative side.
	c := NewAmendmentInFlightCheck(policy.AmendmentInFlightCheckConfig{})
	proposed := time.Date(2026, 5, 17, 12, 0, 0, 0, time.UTC)
	res := c.Evaluate(Request{
		AmendmentPending:    true,
		AmendmentProposedAt: proposed,
		At:                  proposed,
	})
	if res.Decision != DecisionRefuse {
		t.Errorf("expected refuse on race timestamp, got %s", res.Decision)
	}
}

func TestAmendmentInFlight_NoProposalTimeRefusesAll(t *testing.T) {
	c := NewAmendmentInFlightCheck(policy.AmendmentInFlightCheckConfig{})
	res := c.Evaluate(Request{
		AmendmentPending:    true,
		AmendmentProposedAt: time.Time{}, // unknown
		At:                  time.Now(),
	})
	if res.Decision != DecisionRefuse {
		t.Errorf("expected refuse when proposal time unknown, got %s", res.Decision)
	}
}
