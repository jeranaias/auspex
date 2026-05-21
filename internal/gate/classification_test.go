package gate

import (
	"testing"

	"github.com/thornveil-ai/auspex/internal/policy"
)

func newClsCheck(t *testing.T, dataClass string) *ClassificationGateCheck {
	t.Helper()
	c, err := NewClassificationGateCheck(policy.ClassificationGateCheckConfig{
		CallerClearanceMin: dataClass,
		DataClassification: dataClass,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClassification_CallerEqualsDataAllow(t *testing.T) {
	c := newClsCheck(t, "CUI")
	r := c.Evaluate(Request{CallerClearance: "CUI"})
	if r.Decision != DecisionAllow {
		t.Errorf("equal rank should allow, got %+v", r)
	}
}

func TestClassification_CallerHigherAllow(t *testing.T) {
	c := newClsCheck(t, "CUI")
	r := c.Evaluate(Request{CallerClearance: "SECRET"})
	if r.Decision != DecisionAllow {
		t.Errorf("higher rank should allow, got %+v", r)
	}
}

func TestClassification_CallerLowerRefuse(t *testing.T) {
	c := newClsCheck(t, "SECRET")
	r := c.Evaluate(Request{CallerClearance: "UNCLASS"})
	if r.Decision != DecisionRefuse || r.Reason != "INSUFFICIENT_CLEARANCE" {
		t.Errorf("expected INSUFFICIENT_CLEARANCE, got %+v", r)
	}
}

func TestClassification_EmptyCallerDefaultsToUNCLASS(t *testing.T) {
	c := newClsCheck(t, "CUI")
	r := c.Evaluate(Request{CallerClearance: ""}) // empty → UNCLASS (rank 0)
	if r.Decision != DecisionRefuse {
		t.Errorf("empty caller against CUI should refuse, got %+v", r)
	}
}

func TestClassification_InvalidCallerRefuse(t *testing.T) {
	c := newClsCheck(t, "CUI")
	r := c.Evaluate(Request{CallerClearance: "BANANA"})
	if r.Decision != DecisionRefuse || r.Reason != "INVALID_CLEARANCE" {
		t.Errorf("expected INVALID_CLEARANCE, got %+v", r)
	}
}

func TestClassification_NoDataClassWarn(t *testing.T) {
	c, _ := NewClassificationGateCheck(policy.ClassificationGateCheckConfig{
		// no data_classification declared
	})
	r := c.Evaluate(Request{CallerClearance: "UNCLASS"})
	if r.Decision != DecisionAllow || r.Reason != "NO_DATA_CLASSIFICATION" {
		t.Errorf("expected NO_DATA_CLASSIFICATION warn-allow, got %+v", r)
	}
}

func TestClassification_BadDataClassRefusedAtConstruction(t *testing.T) {
	_, err := NewClassificationGateCheck(policy.ClassificationGateCheckConfig{
		DataClassification: "BANANA",
	})
	if err == nil {
		t.Fatal("expected error on bad data_classification")
	}
}

func TestClassification_FOUOAndCUIEquivalent(t *testing.T) {
	c := newClsCheck(t, "UNCLASS//FOUO")
	r := c.Evaluate(Request{CallerClearance: "CUI"})
	if r.Decision != DecisionAllow {
		t.Errorf("CUI must be ≥ FOUO (same rank), got %+v", r)
	}
	r = c.Evaluate(Request{CallerClearance: "CONTROLLED_UNCLASSIFIED"})
	if r.Decision != DecisionAllow {
		t.Errorf("CONTROLLED_UNCLASSIFIED must be ≥ FOUO, got %+v", r)
	}
}
