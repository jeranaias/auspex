package gate

import (
	"fmt"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// ClassificationGateCheck refuses requests whose CallerClearance rank is
// below the engagement's DataClassification rank.
//
// Rank derivation matches the federal-classification table used by
// policy/lint.go: UNCLASS=0, UNCLASS//FOUO=1, CUI=1, SECRET=2,
// SECRET//NOFORN=2, TS=3, TS//SCI=4.
//
// CUI under 32 CFR 2002 functionally replaced FOUO in current practice
// and is treated at the same rank.
type ClassificationGateCheck struct {
	cfg policy.ClassificationGateCheckConfig

	dataRank  int
	dataKnown bool
}

// NewClassificationGateCheck constructs the check from a compiled config block.
//
// Returns an error if the data_classification value is unknown; the gate
// refuses to load policies with unrecognized classifications rather than
// silently allowing requests of unknown clearance level.
func NewClassificationGateCheck(cfg policy.ClassificationGateCheckConfig) (*ClassificationGateCheck, error) {
	dataRank, ok := classRank(cfg.DataClassification)
	if !ok && cfg.DataClassification != "" {
		return nil, fmt.Errorf("ClassificationGateCheck: unknown data_classification %q",
			cfg.DataClassification)
	}
	return &ClassificationGateCheck{
		cfg:       cfg,
		dataRank:  dataRank,
		dataKnown: ok,
	}, nil
}

// Name returns the check identifier.
func (c *ClassificationGateCheck) Name() string { return "ClassificationGateCheck" }

// Evaluate compares CallerClearance rank to data_classification rank.
func (c *ClassificationGateCheck) Evaluate(req Request) Result {
	now := req.At
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// If policy didn't declare a data classification, allow with warning.
	if !c.dataKnown {
		return Result{
			Decision:    DecisionAllow,
			Reason:      "NO_DATA_CLASSIFICATION",
			Check:       c.Name(),
			Detail:      map[string]any{"warning": "policy has no data_classification; gate cannot enforce"},
			EvaluatedAt: now,
		}
	}

	caller := req.CallerClearance
	if caller == "" {
		caller = "UNCLASS"
	}
	callerRank, callerKnown := classRank(caller)
	if !callerKnown {
		return c.refuse(now, "INVALID_CLEARANCE",
			fmt.Sprintf("caller clearance %q not recognized", caller),
			map[string]any{"caller": caller})
	}

	if callerRank < c.dataRank {
		return c.refuse(now, "INSUFFICIENT_CLEARANCE",
			fmt.Sprintf("caller clearance %s below data classification %s",
				caller, c.cfg.DataClassification),
			map[string]any{
				"caller":              caller,
				"caller_rank":         callerRank,
				"data_classification": c.cfg.DataClassification,
				"data_rank":           c.dataRank,
			})
	}

	return Result{
		Decision: DecisionAllow,
		Reason:   "CLEARANCE_OK",
		Check:    c.Name(),
		Detail: map[string]any{
			"caller":              caller,
			"data_classification": c.cfg.DataClassification,
		},
		EvaluatedAt: now,
	}
}

func (c *ClassificationGateCheck) refuse(at time.Time, reason, msg string, detail map[string]any) Result {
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

// classRank returns the integer rank of a federal classification marker.
// Mirrors the table in policy/lint.go to keep gate runtime and policy
// linter in sync. CUI and UNCLASS//FOUO at same rank per current practice.
func classRank(s string) (int, bool) {
	rank := map[string]int{
		"UNCLASS":                 0,
		"UNCLASS//FOUO":           1,
		"CUI":                     1,
		"CONTROLLED_UNCLASSIFIED": 1,
		"SECRET":                  2,
		"SECRET//NOFORN":          2,
		"TS":                      3,
		"TS//SCI":                 4,
	}
	r, ok := rank[s]
	return r, ok
}
