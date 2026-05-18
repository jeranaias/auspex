// Package agent -- TreeSearch is the v0.6 scaffold for a tree-search-
// over-plan-space stuck-step retry mechanism. When Best-of-N (PR #88)
// has been exhausted and the planner is still stuck on a step, expand
// the search horizon: explore K plan branches each with M depth and
// score the leaves via the same rule-based Verifier used by Best-of-N.
//
// v0.6 ships interface + tests + a deterministic in-memory expander
// so the orchestrator can opt into tree-search without an LLM round-
// trip per node. v0.7 plan wires a Sampler interface so the executor
// can drive vLLM expansions when a stuck step survives N replans.
//
// Federal-fit framing: tree-search exploration is bounded + auditable.
// Every node expansion + score writes a `treesearch_node` finding into
// the audit chain so the AO sees the search frontier, not just the
// winning leaf. Greedy + budget-bounded -- not full MCTS -- to keep the
// chain length tractable for after-action review.
//
// Compliance posture
//   - NIST AI RMF MAP-3.5 (transparent decision flow)
//   - GAO-21-519SP Performance (every search step recorded)
//
// Per docs/internal/PATH-FORWARD-2026-05-17.md Phase 3 Day 64-70
// agent-capability roadmap (Tier 4.2).
package agent

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
)

// TreeSearchNode is one candidate plan step under exploration.
type TreeSearchNode struct {
	// ID uniquely identifies the node within a single search tree.
	// Format: "n-<depth>-<index>" -- monotonic per search.
	ID string

	// ParentID is the node this expansion came from (empty for root).
	ParentID string

	// Depth is the distance from root. 0 = root; pruned when >= MaxDepth.
	Depth int

	// PlanFragment is the candidate next-step description the expander
	// produced. Opaque string from the agent layer's perspective; the
	// auspex chain logs it verbatim so AOs see what was considered.
	PlanFragment string

	// Score is the Verifier-assigned merit for this node. Higher is
	// better; zero or negative means prune. Implementations may include
	// rule-based + LLM-based signals as long as the score is a float.
	Score float64

	// PruneReason is non-empty when the node was pruned. Populated by
	// Expand when budget exceeds MaxDepth or the score falls below
	// MinKeepScore.
	PruneReason string

	// Children populated during Search. Read-only after Search returns.
	Children []*TreeSearchNode
}

// Expander produces candidate child nodes for a given parent. Tests
// inject a deterministic in-memory expander; production wraps the
// strategist LLM. The seam keeps the search algorithm reusable across
// expansion strategies (rule-based, sampled, hybrid).
type Expander interface {
	// Expand returns up to BranchFactor children for parent. ctx
	// cancellation must terminate any in-flight LLM call.
	Expand(ctx context.Context, parent *TreeSearchNode, branchFactor int) ([]*TreeSearchNode, error)
}

// Scorer assigns a merit Score to a node. Best-of-N's rule-based
// Verifier satisfies this interface; production may add an LLM-driven
// scorer. Pure function on the node -- no I/O so scores are stable
// across audit-chain replay.
type Scorer interface {
	Score(node *TreeSearchNode) float64
}

// TreeSearchConfig parameterizes a single search.
type TreeSearchConfig struct {
	// MaxDepth caps the search tree height. Depth 0 = root only.
	// Default 3 -- enough to surface "broader retry" lift without
	// blowing context budget on long expansion chains.
	MaxDepth int

	// BranchFactor caps expansions per parent. Default 3 -- mirrors
	// Best-of-N's K=3 candidate sampling.
	BranchFactor int

	// MinKeepScore drops nodes whose Scorer.Score falls below this
	// threshold. Default 0 -- prune negative-merit branches but allow
	// zero-score speculative paths.
	MinKeepScore float64

	// MaxNodes is a hard ceiling on total node expansions. Default
	// 100 -- prevents runaway searches when MaxDepth and BranchFactor
	// would otherwise produce a combinatorial explosion.
	MaxNodes int
}

// DefaultTreeSearchConfig returns the v0.6 default parameters.
func DefaultTreeSearchConfig() TreeSearchConfig {
	return TreeSearchConfig{
		MaxDepth:     3,
		BranchFactor: 3,
		MinKeepScore: 0,
		MaxNodes:     100,
	}
}

// TreeSearchResult is the bundle returned by Search. Best is the
// highest-scoring leaf reachable from root; Nodes is every node visited
// (for audit-chain emission).
type TreeSearchResult struct {
	Best   *TreeSearchNode
	Nodes  []*TreeSearchNode
	Pruned int
}

// Errors returned by tree search.
var (
	ErrExpanderRequired = errors.New("treesearch: expander required")
	ErrScorerRequired   = errors.New("treesearch: scorer required")
	ErrBudgetExceeded   = errors.New("treesearch: node budget exceeded")
)

// TreeSearch runs a bounded best-first search rooted at rootFragment.
// Returns the best leaf + every visited node so the orchestrator can
// emit per-node audit entries. Pure -- no Server / chain access from
// this layer; the caller handles audit emission.
//
// Algorithm: greedy best-first. At each step, take the highest-scored
// unexpanded node, expand it via Expander.Expand, score the children
// via Scorer, prune children below MinKeepScore, append them to the
// frontier. Stop when frontier is empty, MaxNodes reached, or no
// remaining node beats MinKeepScore.
func TreeSearch(
	ctx context.Context,
	rootFragment string,
	expander Expander,
	scorer Scorer,
	cfg TreeSearchConfig,
) (*TreeSearchResult, error) {
	if expander == nil {
		return nil, ErrExpanderRequired
	}
	if scorer == nil {
		return nil, ErrScorerRequired
	}
	if cfg.MaxDepth <= 0 {
		cfg = DefaultTreeSearchConfig()
	}

	root := &TreeSearchNode{
		ID:           "n-0-0",
		Depth:        0,
		PlanFragment: rootFragment,
	}
	root.Score = scorer.Score(root)

	all := []*TreeSearchNode{root}
	frontier := []*TreeSearchNode{root}
	pruned := 0
	nextID := 1

	for len(frontier) > 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(all) >= cfg.MaxNodes {
			return nil, ErrBudgetExceeded
		}

		// Pop highest-scoring frontier element.
		sort.SliceStable(frontier, func(i, j int) bool {
			return frontier[i].Score > frontier[j].Score
		})
		parent := frontier[0]
		frontier = frontier[1:]

		if parent.Depth >= cfg.MaxDepth {
			continue
		}

		kids, err := expander.Expand(ctx, parent, cfg.BranchFactor)
		if err != nil {
			return nil, fmt.Errorf("expand %s: %w", parent.ID, err)
		}
		for _, kid := range kids {
			kid.ParentID = parent.ID
			kid.Depth = parent.Depth + 1
			if kid.ID == "" {
				kid.ID = fmt.Sprintf("n-%d-%d", kid.Depth, nextID)
				nextID++
			}
			kid.Score = scorer.Score(kid)
			if kid.Score < cfg.MinKeepScore {
				kid.PruneReason = fmt.Sprintf("score %.2f < min %.2f", kid.Score, cfg.MinKeepScore)
				pruned++
				continue
			}
			parent.Children = append(parent.Children, kid)
			all = append(all, kid)
			frontier = append(frontier, kid)
		}
	}

	best := all[0]
	for _, n := range all {
		if n.Score > best.Score {
			best = n
		}
	}
	return &TreeSearchResult{Best: best, Nodes: all, Pruned: pruned}, nil
}

// staticExpander is a deterministic in-memory Expander used by tests
// and by the v0.6 scaffold-mode integration (no LLM round-trip per
// node). Stores precomputed expansions keyed on parent.PlanFragment;
// missing keys return empty.
//
// Thread-safe: Expand uses a read lock so concurrent callers are safe.
// Useful for deterministic regression tests + benchmarks of the search
// algorithm itself (independent of LLM nondeterminism).
type StaticExpander struct {
	mu          sync.RWMutex
	expansions  map[string][]string
}

// NewStaticExpander returns a deterministic expander. expansions maps
// parent fragments to ordered child fragments.
func NewStaticExpander(expansions map[string][]string) *StaticExpander {
	cp := make(map[string][]string, len(expansions))
	for k, v := range expansions {
		clone := make([]string, len(v))
		copy(clone, v)
		cp[k] = clone
	}
	return &StaticExpander{expansions: cp}
}

// Expand looks up children for parent.PlanFragment.
func (s *StaticExpander) Expand(_ context.Context, parent *TreeSearchNode, branchFactor int) ([]*TreeSearchNode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	frags := s.expansions[parent.PlanFragment]
	if len(frags) > branchFactor {
		frags = frags[:branchFactor]
	}
	out := make([]*TreeSearchNode, 0, len(frags))
	for _, f := range frags {
		out = append(out, &TreeSearchNode{PlanFragment: f})
	}
	return out, nil
}

// FragmentScorer scores nodes by a fragment->float map. Fragments
// without explicit scores default to zero. Mirrors the Best-of-N
// rule-based Verifier shape, just lifted to tree nodes.
type FragmentScorer struct {
	Scores map[string]float64
}

// Score returns the table entry for node.PlanFragment.
func (f FragmentScorer) Score(node *TreeSearchNode) float64 {
	if f.Scores == nil {
		return 0
	}
	return f.Scores[node.PlanFragment]
}
