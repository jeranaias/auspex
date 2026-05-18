package agent

import (
	"context"
	"errors"
	"testing"
)

func TestTreeSearch_FindsBestLeafInSimpleGraph(t *testing.T) {
	// root -> [A, B]
	// A    -> [A1 (low), A2 (high)]
	// B    -> [B1 (medium)]
	expander := NewStaticExpander(map[string][]string{
		"root": {"A", "B"},
		"A":    {"A1", "A2"},
		"B":    {"B1"},
	})
	scorer := FragmentScorer{Scores: map[string]float64{
		"root": 1.0,
		"A":    2.0,
		"A1":   1.0,
		"A2":   5.0, // winner
		"B":    3.0,
		"B1":   3.5,
	}}
	res, err := TreeSearch(context.Background(), "root", expander, scorer,
		TreeSearchConfig{MaxDepth: 3, BranchFactor: 3, MinKeepScore: 0, MaxNodes: 50})
	if err != nil {
		t.Fatalf("TreeSearch: %v", err)
	}
	if res.Best == nil {
		t.Fatal("expected a Best node")
	}
	if res.Best.PlanFragment != "A2" {
		t.Errorf("Best.PlanFragment = %q, want A2", res.Best.PlanFragment)
	}
	if res.Best.Score != 5.0 {
		t.Errorf("Best.Score = %f, want 5.0", res.Best.Score)
	}
	if len(res.Nodes) < 4 {
		t.Errorf("Nodes count = %d, want >=4", len(res.Nodes))
	}
}

func TestTreeSearch_PrunesBelowMinKeepScore(t *testing.T) {
	expander := NewStaticExpander(map[string][]string{
		"root": {"good", "bad"},
	})
	scorer := FragmentScorer{Scores: map[string]float64{
		"root": 1.0,
		"good": 2.0,
		"bad":  -1.0, // pruned
	}}
	res, err := TreeSearch(context.Background(), "root", expander, scorer,
		TreeSearchConfig{MaxDepth: 2, BranchFactor: 3, MinKeepScore: 0, MaxNodes: 50})
	if err != nil {
		t.Fatalf("TreeSearch: %v", err)
	}
	if res.Pruned != 1 {
		t.Errorf("Pruned = %d, want 1", res.Pruned)
	}
	for _, n := range res.Nodes {
		if n.PlanFragment == "bad" {
			t.Errorf("pruned node %q should not be in Nodes", n.PlanFragment)
		}
	}
}

func TestTreeSearch_RespectsMaxDepth(t *testing.T) {
	expander := NewStaticExpander(map[string][]string{
		"root": {"d1"},
		"d1":   {"d2"},
		"d2":   {"d3"}, // exceeds MaxDepth=2
	})
	scorer := FragmentScorer{Scores: map[string]float64{
		"d1": 1, "d2": 1, "d3": 1,
	}}
	res, _ := TreeSearch(context.Background(), "root", expander, scorer,
		TreeSearchConfig{MaxDepth: 2, BranchFactor: 1, MinKeepScore: 0, MaxNodes: 50})
	for _, n := range res.Nodes {
		if n.PlanFragment == "d3" {
			t.Errorf("expansion should have stopped at MaxDepth=2; found %q", n.PlanFragment)
		}
	}
}

func TestTreeSearch_RespectsMaxNodes(t *testing.T) {
	// Wide tree that would explode without the budget.
	exp := map[string][]string{}
	for i := 0; i < 20; i++ {
		exp["root"] = append(exp["root"], "child")
	}
	expander := NewStaticExpander(exp)
	scorer := FragmentScorer{Scores: map[string]float64{"root": 1, "child": 1}}
	_, err := TreeSearch(context.Background(), "root", expander, scorer,
		TreeSearchConfig{MaxDepth: 5, BranchFactor: 20, MinKeepScore: 0, MaxNodes: 5})
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Errorf("expected ErrBudgetExceeded, got %v", err)
	}
}

func TestTreeSearch_RequiresExpanderAndScorer(t *testing.T) {
	scorer := FragmentScorer{}
	expander := NewStaticExpander(nil)
	if _, err := TreeSearch(context.Background(), "r", nil, scorer, DefaultTreeSearchConfig()); !errors.Is(err, ErrExpanderRequired) {
		t.Errorf("nil expander: expected ErrExpanderRequired, got %v", err)
	}
	if _, err := TreeSearch(context.Background(), "r", expander, nil, DefaultTreeSearchConfig()); !errors.Is(err, ErrScorerRequired) {
		t.Errorf("nil scorer: expected ErrScorerRequired, got %v", err)
	}
}

func TestTreeSearch_ContextCancellationStops(t *testing.T) {
	expander := NewStaticExpander(map[string][]string{
		"root": {"a", "b"},
	})
	scorer := FragmentScorer{Scores: map[string]float64{"root": 1, "a": 1, "b": 1}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled
	_, err := TreeSearch(ctx, "root", expander, scorer, DefaultTreeSearchConfig())
	if err == nil {
		t.Fatal("expected context cancellation error")
	}
}

func TestStaticExpander_RespectsBranchFactor(t *testing.T) {
	expander := NewStaticExpander(map[string][]string{
		"p": {"a", "b", "c", "d", "e"},
	})
	children, err := expander.Expand(context.Background(), &TreeSearchNode{PlanFragment: "p"}, 2)
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	if len(children) != 2 {
		t.Errorf("expected 2 children with branchFactor=2, got %d", len(children))
	}
}
