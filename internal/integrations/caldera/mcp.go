package caldera

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// MCPBridge translates auspex Strategist tool calls into Caldera
// ability dispatches and harvests the results back into a shape the
// auspex Runner expects (wrapper.Finding-equivalent payloads).
//
// "MCP" here is the bridge's contract with auspex, not literally
// the Model Context Protocol wire spec -- the Strategist runs in-
// process via Go calls, not an MCP socket. The naming preserves the
// Caldera-MCP-plugin lineage for federal-sales conversations ("we
// integrate via the same MCP shape MITRE built").
//
// Federal compliance posture:
//   - The bridge consumes Caldera's REST API only; no custom Sandcat
//     payload generation. Whatever Caldera ships as an ability is
//     what gets executed.
//   - Every dispatched ability becomes an auspex audit entry of
//     kind=tool_invocation with detail.tool="caldera_ability" plus
//     the ATT&CK technique + ability ID. Federal AOs can map every
//     auspex action back to its ATT&CK source.
//   - Operator-signed engagement scope still gates: the auspex
//     gate authorizes "caldera_ability" as a wrapper-level entry
//     point per engagement, and the per-ability ATT&CK technique
//     can be further restricted via abilityAllowlist.
type MCPBridge struct {
	// Client is the Caldera REST client. Required.
	Client *Client

	// AbilityAllowlist optionally restricts which ATT&CK techniques
	// the bridge will dispatch. Empty list = allow all (the
	// engagement policy is the only gate). Populated by the
	// signed engagement policy at bridge startup so federal
	// authorization remains the source of truth.
	AbilityAllowlist map[string]struct{}

	// abilityCache memoizes the ability-id -> Ability lookup so
	// repeated dispatches in one engagement don't hammer Caldera's
	// /api/v2/abilities endpoint.
	abilityCache sync.Map // map[string]Ability
}

// NewMCPBridge constructs a bridge wrapping a Caldera client.
func NewMCPBridge(client *Client) (*MCPBridge, error) {
	if client == nil {
		return nil, errors.New("MCPBridge: Client required")
	}
	return &MCPBridge{
		Client: client,
	}, nil
}

// DispatchInput is what the auspex bridge daemon passes when the
// Strategist proposes a Caldera ability step. Maps cleanly onto
// wrapper.Invocation but lives here to avoid an import cycle.
type DispatchInput struct {
	// AbilityID is the Caldera ability_id (e.g. "abc-123-...").
	// One of AbilityID or Technique must be set.
	AbilityID string

	// Technique is the ATT&CK technique ID (e.g. "T1018"). When
	// AbilityID is empty, the bridge resolves the first matching
	// ability for the given platform. Production engagements
	// should prefer AbilityID for determinism.
	Technique string

	// Platform restricts ability resolution: "linux", "windows",
	// "darwin". Required when AbilityID is empty.
	Platform string

	// AgentPaw names the Sandcat implant to dispatch against.
	// Required.
	AgentPaw string

	// OperationID names the existing Caldera operation. The bridge
	// dispatches to it as a "potential link" so the operation's
	// planner picks it up. Required.
	OperationID string
}

// DispatchResult is what the bridge returns. Maps onto an auspex
// finding the Runner can record in the audit chain.
type DispatchResult struct {
	LinkID     string
	AbilityID  string
	Technique  string
	Status     int
	OutputB64  string // base64 (Caldera-native; bridge does not decode)
	Output     string // best-effort decoded output (capped at 10 KB)
	Successful bool
}

// Dispatch issues one ability against one agent inside an existing
// operation. Returns DispatchResult or an error. The bridge does
// NOT block waiting for the agent to complete the ability; status
// is "pending" at return time. Callers poll via GetOperationLinks
// for the eventual outcome.
func (b *MCPBridge) Dispatch(ctx context.Context, in DispatchInput) (*DispatchResult, error) {
	if in.AgentPaw == "" {
		return nil, errors.New("Dispatch: AgentPaw required")
	}
	if in.OperationID == "" {
		return nil, errors.New("Dispatch: OperationID required")
	}
	if in.AbilityID == "" && in.Technique == "" {
		return nil, errors.New("Dispatch: AbilityID or Technique required")
	}

	abilityID := in.AbilityID
	if abilityID == "" {
		resolved, err := b.resolveAbility(ctx, in.Technique, in.Platform)
		if err != nil {
			return nil, fmt.Errorf("resolve %s on %s: %w", in.Technique, in.Platform, err)
		}
		abilityID = resolved.ID
	}

	if !b.allowAbility(abilityID, in.Technique) {
		return nil, fmt.Errorf(
			"ability %q (technique %q) not in engagement allowlist",
			abilityID, in.Technique,
		)
	}

	link, err := b.Client.DispatchAbility(ctx, in.OperationID, abilityID, in.AgentPaw)
	if err != nil {
		return nil, fmt.Errorf("dispatch ability: %w", err)
	}

	return &DispatchResult{
		LinkID:     link.ID,
		AbilityID:  link.AbilityID,
		Technique:  in.Technique,
		Status:     link.Status,
		OutputB64:  link.Output,
		Successful: link.Status == 0,
	}, nil
}

// resolveAbility looks up the Caldera ability_id matching a given
// ATT&CK technique + platform. Caches the result so the same
// technique resolution doesn't hammer Caldera within an engagement.
func (b *MCPBridge) resolveAbility(ctx context.Context, technique, platform string) (*Ability, error) {
	if v, ok := b.abilityCache.Load(technique + "/" + platform); ok {
		a := v.(Ability)
		return &a, nil
	}
	abilities, err := b.Client.ListAbilities(ctx, "", technique)
	if err != nil {
		return nil, err
	}
	for _, a := range abilities {
		if platform == "" {
			b.abilityCache.Store(technique+"/", a)
			return &a, nil
		}
		for _, p := range a.Platforms {
			if strings.EqualFold(p, platform) {
				b.abilityCache.Store(technique+"/"+platform, a)
				return &a, nil
			}
		}
	}
	return nil, fmt.Errorf("no ability for technique=%s platform=%s", technique, platform)
}

// allowAbility returns true when the ability or technique is
// allowed by the bridge's allowlist (empty allowlist = allow all,
// because the engagement policy is the authoritative gate).
func (b *MCPBridge) allowAbility(abilityID, technique string) bool {
	if len(b.AbilityAllowlist) == 0 {
		return true
	}
	if _, ok := b.AbilityAllowlist[abilityID]; ok {
		return true
	}
	if technique != "" {
		if _, ok := b.AbilityAllowlist[technique]; ok {
			return true
		}
	}
	return false
}

// EnsureOperation finds an existing operation by name or creates a
// new one. Used by the bridge daemon at the start of every auspex
// engagement so all of that engagement's Caldera activity rolls up
// under a single operation ID.
func (b *MCPBridge) EnsureOperation(ctx context.Context, name, adversaryID, group string) (*Operation, error) {
	// In production we'd list existing ops and look for one matching
	// name; for the prototype we always create. Caldera v5's name
	// uniqueness is loose; operator-side naming convention is the
	// real key.
	return b.Client.CreateOperation(ctx, CreateOperationRequest{
		Name:      name,
		Adversary: adversaryID,
		Group:     group,
	})
}

// HarvestResults pulls every link result for an operation. Used by
// the bridge daemon's poll loop to surface execution outcomes back
// into the auspex audit chain.
func (b *MCPBridge) HarvestResults(ctx context.Context, opID string) ([]LinkResult, error) {
	return b.Client.GetOperationLinks(ctx, opID)
}
