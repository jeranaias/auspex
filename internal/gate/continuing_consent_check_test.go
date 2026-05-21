package gate

import (
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/commitment"
	"github.com/thornveil-ai/auspex/internal/policy"
)

func TestContinuingConsent_Name(t *testing.T) {
	c := NewContinuingConsentCheck(policy.ContinuingConsentCheckConfig{})
	if c.Name() != "ContinuingConsentCheck" {
		t.Errorf("name: %s", c.Name())
	}
}

func TestContinuingConsent_TierBelowThresholdAllowsWithoutReceipt(t *testing.T) {
	c := NewContinuingConsentCheck(policy.ContinuingConsentCheckConfig{
		RevalidateEverySeconds: 1800,
		RevalidateAtTierAbove:  "T4",
	})
	for _, tier := range []RiskTier{TierT0, TierT1, TierT2, TierT3, TierT4} {
		r := c.Evaluate(Request{RiskTier: tier})
		if r.Decision != DecisionAllow {
			t.Errorf("tier %s: expected allow, got %s (%s)", tier, r.Decision, r.Reason)
		}
		if r.Reason != "CONSENT_NOT_REQUIRED" {
			t.Errorf("tier %s: reason %s", tier, r.Reason)
		}
	}
}

func TestContinuingConsent_AboveThresholdNoReceiptEscalates(t *testing.T) {
	c := NewContinuingConsentCheck(policy.ContinuingConsentCheckConfig{
		RevalidateEverySeconds: 1800,
		RevalidateAtTierAbove:  "T4",
	})
	r := c.Evaluate(Request{
		RiskTier: TierT5,
		At:       time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC),
	})
	if r.Decision != DecisionEscalate {
		t.Errorf("expected escalate, got %s (%s)", r.Decision, r.Reason)
	}
	if r.Reason != "CONTINUING_CONSENT_REQUIRED" {
		t.Errorf("reason: %s", r.Reason)
	}
}

func TestContinuingConsent_AboveThresholdFreshReceiptAllows(t *testing.T) {
	c := NewContinuingConsentCheck(policy.ContinuingConsentCheckConfig{
		RevalidateEverySeconds: 1800,
		RevalidateAtTierAbove:  "T4",
	})
	at := time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC)
	receipt := &commitment.Receipt{
		CommitmentID: "rec-fresh",
		SignedBy:     "user-jdoe",
		SignedAt:     at.Add(-15 * time.Minute), // inside window
	}
	r := c.Evaluate(Request{
		RiskTier:    TierT5,
		At:          at,
		Commitments: []*commitment.Receipt{receipt},
	})
	if r.Decision != DecisionAllow {
		t.Errorf("expected allow, got %s (%s)", r.Decision, r.Reason)
	}
	if r.Reason != "CONSENT_FRESH" {
		t.Errorf("reason: %s", r.Reason)
	}
	if r.Detail["receipt_id"] != "rec-fresh" {
		t.Errorf("receipt_id detail: %v", r.Detail["receipt_id"])
	}
}

func TestContinuingConsent_StaleReceiptEscalates(t *testing.T) {
	c := NewContinuingConsentCheck(policy.ContinuingConsentCheckConfig{
		RevalidateEverySeconds: 1800,
		RevalidateAtTierAbove:  "T4",
	})
	at := time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC)
	stale := &commitment.Receipt{
		CommitmentID: "rec-stale",
		SignedBy:     "user-jdoe",
		SignedAt:     at.Add(-60 * time.Minute), // outside 30-min window
	}
	r := c.Evaluate(Request{
		RiskTier:    TierT5,
		At:          at,
		Commitments: []*commitment.Receipt{stale},
	})
	if r.Decision != DecisionEscalate {
		t.Errorf("expected escalate (stale receipt), got %s", r.Decision)
	}
}

func TestContinuingConsent_FutureReceiptRejected(t *testing.T) {
	c := NewContinuingConsentCheck(policy.ContinuingConsentCheckConfig{
		RevalidateEverySeconds: 1800,
		RevalidateAtTierAbove:  "T4",
	})
	at := time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC)
	future := &commitment.Receipt{
		CommitmentID: "rec-future",
		SignedBy:     "user-jdoe",
		SignedAt:     at.Add(15 * time.Minute), // in the future relative to request
	}
	r := c.Evaluate(Request{
		RiskTier:    TierT5,
		At:          at,
		Commitments: []*commitment.Receipt{future},
	})
	if r.Decision != DecisionEscalate {
		t.Errorf("expected escalate (future-dated receipt rejected), got %s", r.Decision)
	}
}

func TestContinuingConsent_PicksFreshestReceipt(t *testing.T) {
	c := NewContinuingConsentCheck(policy.ContinuingConsentCheckConfig{
		RevalidateEverySeconds: 1800,
		RevalidateAtTierAbove:  "T4",
	})
	at := time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC)
	older := &commitment.Receipt{
		CommitmentID: "rec-older",
		SignedAt:     at.Add(-25 * time.Minute),
	}
	newer := &commitment.Receipt{
		CommitmentID: "rec-newer",
		SignedAt:     at.Add(-5 * time.Minute),
	}
	r := c.Evaluate(Request{
		RiskTier:    TierT5,
		At:          at,
		Commitments: []*commitment.Receipt{older, newer},
	})
	if r.Decision != DecisionAllow {
		t.Fatalf("expected allow, got %s", r.Decision)
	}
	if r.Detail["receipt_id"] != "rec-newer" {
		t.Errorf("expected newest receipt to be chosen, got %v", r.Detail["receipt_id"])
	}
}

func TestContinuingConsent_NilReceiptsTolerated(t *testing.T) {
	c := NewContinuingConsentCheck(policy.ContinuingConsentCheckConfig{
		RevalidateEverySeconds: 1800,
		RevalidateAtTierAbove:  "T4",
	})
	at := time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC)
	r := c.Evaluate(Request{
		RiskTier:    TierT5,
		At:          at,
		Commitments: []*commitment.Receipt{nil, nil},
	})
	if r.Decision != DecisionEscalate {
		t.Errorf("nil-only receipts should still escalate, got %s", r.Decision)
	}
}

func TestContinuingConsent_DefaultWindow(t *testing.T) {
	// RevalidateEverySeconds <= 0 should default to 1800 (30 min)
	c := NewContinuingConsentCheck(policy.ContinuingConsentCheckConfig{
		RevalidateAtTierAbove: "T4",
	})
	at := time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC)
	receipt := &commitment.Receipt{
		CommitmentID: "rec-default-window",
		SignedAt:     at.Add(-25 * time.Minute), // within default 30-min
	}
	r := c.Evaluate(Request{
		RiskTier:    TierT5,
		At:          at,
		Commitments: []*commitment.Receipt{receipt},
	})
	if r.Decision != DecisionAllow {
		t.Errorf("default window should accept 25-min-old receipt, got %s", r.Decision)
	}
}
