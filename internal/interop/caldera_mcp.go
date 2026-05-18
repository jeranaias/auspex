// Package interop wires auspex into third-party agent + emulation
// frameworks. v0.6 Phase 3 prep: CalderaMCPAdapter translates
// auspex audit-chain events into MITRE Caldera-MCP ATT&CK technique
// invocations, and vice versa.
//
// The interop story: auspex is the policy + reasoning layer; Caldera
// is MITRE's adversary-emulation execution engine. Federal customers
// procure Caldera through MITRE; positioning auspex AS the LLM-driven
// strategist over Caldera's emulation library lets auspex sit on top
// of an existing federal procurement vehicle instead of competing
// with it.
//
// The adapter is a translator -- not a replacement. Caldera's plugin
// MCP server exposes "abilities" (catalog of TTPs mapped to ATT&CK
// technique IDs); auspex calls those abilities by ATT&CK ID and
// translates the per-step results back into auspex Finding entries
// for the audit chain. Federally-defensible: every Caldera ability
// invocation is itself logged in the auspex chain with the matching
// ATT&CK technique reference.
//
// Reference upstream: github.com/mitre/mcp ("Caldera MCP Plugin").
// As of 2026-05-17 the upstream MCP plugin has 6 commits, no
// releases. We code against the canonical method shape it documents
// (abilities.list, abilities.invoke) -- if the upstream API shifts,
// CalderaMCPClient is the seam to update.
//
// Compliance posture:
//   - MITRE ATT&CK alignment by construction (techniques come from
//     Caldera; auspex doesn't invent them)
//   - NIST AI RMF MEAS-2.6 -- per-step ATT&CK technique IDs surface
//     into the failure-mode taxonomy
//   - GAO-21-519SP Data principle -- attribution flows through:
//     auspex emits an attck_reference Finding for every Caldera
//     ability invocation, citing the upstream Caldera ability ID
package interop

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jeranaias/auspex/internal/wrapper"
)

// CalderaAbility is one Caldera-side ability the MCP exposes. Mirrors
// the upstream Caldera ability schema (cf. mitre/caldera ABILITY YAML).
type CalderaAbility struct {
	// ID is the canonical Caldera ability identifier (UUID-shaped).
	ID string `json:"id"`

	// Name is the human-readable label, e.g. "discover-admin-shares".
	Name string `json:"name"`

	// Tactic is the ATT&CK tactic class (discovery, lateral-movement,
	// privilege-escalation, exfiltration, etc.).
	Tactic string `json:"tactic"`

	// TechniqueID is the ATT&CK T-id (T1018, T1110.003, etc.).
	TechniqueID string `json:"technique_id"`

	// Platforms lists the OS classes the ability targets (windows,
	// linux, darwin). auspex routes per-engagement-target accordingly.
	Platforms []string `json:"platforms"`

	// Executor is the Caldera executor name (psh, sh, cmd, etc.).
	// Maps into auspex's wrapper-registry routing decision.
	Executor string `json:"executor"`
}

// CalderaInvocationResult captures a Caldera ability execution outcome.
// Auspex emits one wrapper.Finding per result so the chain records
// (a) which ATT&CK technique was invoked, (b) on which target,
// (c) with what outcome -- all defensible-by-citation to Caldera.
type CalderaInvocationResult struct {
	// AbilityID is the Caldera ability that ran.
	AbilityID string `json:"ability_id"`

	// Target is the auspex-side target the ability ran against
	// (host, URL, share, etc.). Caldera's "agent" terminology mapped
	// onto auspex's target field.
	Target string `json:"target"`

	// Stdout / Stderr / ExitCode mirror the wrapper Output shape so
	// downstream consumers can apply the same flag-extraction +
	// hallucination-detection passes.
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`

	// StartedAt / CompletedAt let auspex compute duration into the
	// audit chain timeline.
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
}

// CalderaMCPClient is the transport-level client interface. v0.6
// scaffold ships the interface + an in-memory stub for testing;
// the concrete MCP-over-stdio + MCP-over-HTTP implementations live
// in a follow-up build tagged `caldera_mcp` so the default `go build`
// doesn't pull in the upstream MCP SDK.
type CalderaMCPClient interface {
	// ListAbilities returns the full ability catalog. Federal-fit:
	// auditors run this and cross-check the ATT&CK technique coverage
	// against the engagement's policy scope.
	ListAbilities(ctx context.Context) ([]CalderaAbility, error)

	// InvokeAbility executes abilityID against target. Returns the
	// per-step result. ctx cancellation must terminate in-flight
	// invocations; production servers cap individual ability runtimes
	// via Caldera's own timeout policy.
	InvokeAbility(ctx context.Context, abilityID, target string) (*CalderaInvocationResult, error)
}

// Errors returned by the adapter.
var (
	ErrCalderaNotConfigured = errors.New("caldera-mcp: client not configured")
	ErrCalderaAbilityNotFound = errors.New("caldera-mcp: ability not found in catalog")
	ErrCalderaNoPlatformMatch = errors.New("caldera-mcp: no ability platform matches target")
)

// CalderaMCPAdapter is the auspex-side facade. Wraps a CalderaMCPClient
// and translates per-invocation calls into auspex wrapper.Finding
// streams.
type CalderaMCPAdapter struct {
	client CalderaMCPClient

	mu       sync.RWMutex
	catalog  []CalderaAbility
	byID     map[string]*CalderaAbility
	byTechID map[string][]*CalderaAbility
}

// NewCalderaMCPAdapter constructs the adapter. nil client returns
// ErrCalderaNotConfigured -- callers should fall back to native
// wrappers when Caldera isn't deployed.
func NewCalderaMCPAdapter(client CalderaMCPClient) (*CalderaMCPAdapter, error) {
	if client == nil {
		return nil, ErrCalderaNotConfigured
	}
	return &CalderaMCPAdapter{
		client:   client,
		byID:     map[string]*CalderaAbility{},
		byTechID: map[string][]*CalderaAbility{},
	}, nil
}

// RefreshCatalog pulls the latest ability catalog from the MCP server
// and rebuilds the in-memory indexes. Call on adapter init + on a
// periodic ticker (or on-demand from an operator endpoint).
//
// Federal-fit: each refresh emits an audit entry shape via the caller
// (kind=caldera_catalog_refresh, detail.ability_count, detail.attck_techniques)
// so auditors can prove which ability set was loaded at engagement time.
func (a *CalderaMCPAdapter) RefreshCatalog(ctx context.Context) error {
	abilities, err := a.client.ListAbilities(ctx)
	if err != nil {
		return fmt.Errorf("caldera-mcp: list abilities: %w", err)
	}
	byID := make(map[string]*CalderaAbility, len(abilities))
	byTechID := make(map[string][]*CalderaAbility)
	catalog := make([]CalderaAbility, len(abilities))
	for i, ab := range abilities {
		catalog[i] = ab
		byID[ab.ID] = &catalog[i]
		if ab.TechniqueID != "" {
			byTechID[ab.TechniqueID] = append(byTechID[ab.TechniqueID], &catalog[i])
		}
	}
	a.mu.Lock()
	a.catalog = catalog
	a.byID = byID
	a.byTechID = byTechID
	a.mu.Unlock()
	return nil
}

// FindByTechnique returns abilities matching an ATT&CK technique ID.
// Strategist uses this to translate intent ("discover SMB shares") into
// a concrete Caldera invocation by mapping the action to T1135 ->
// caldera abilities filtered by platform.
func (a *CalderaMCPAdapter) FindByTechnique(techniqueID, platform string) []CalderaAbility {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := []CalderaAbility{}
	for _, ab := range a.byTechID[techniqueID] {
		if platform == "" || platformMatches(ab.Platforms, platform) {
			out = append(out, *ab)
		}
	}
	return out
}

// Invoke runs the Caldera ability and translates the result into an
// auspex wrapper.Output. The Output.Findings includes:
//   1. A primary `caldera_invocation` finding recording the ability,
//      target, exit code, and Caldera-side metadata (auditable to the
//      upstream catalog).
//   2. An `attck_reference` finding citing the ATT&CK technique +
//      tactic, so the audit chain's technique-coverage matrix builds
//      automatically.
//   3. The standard `shell_exec_output`-shaped finding so existing
//      flag-extraction passes (`scanStdoutForFlags`,
//      `scanDecodedForFlags`) work on Caldera output without
//      additional plumbing.
func (a *CalderaMCPAdapter) Invoke(ctx context.Context, abilityID, target string) (*wrapper.Output, error) {
	a.mu.RLock()
	ability, ok := a.byID[abilityID]
	a.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrCalderaAbilityNotFound, abilityID)
	}

	result, err := a.client.InvokeAbility(ctx, abilityID, target)
	if err != nil {
		return nil, fmt.Errorf("caldera-mcp invoke %s on %s: %w", abilityID, target, err)
	}

	durationMS := int64(0)
	if !result.StartedAt.IsZero() && !result.CompletedAt.IsZero() {
		durationMS = result.CompletedAt.Sub(result.StartedAt).Milliseconds()
	}

	stdoutPreview := result.Stdout
	if len(stdoutPreview) > 3500 {
		stdoutPreview = stdoutPreview[:3500] + "...[truncated]"
	}

	out := &wrapper.Output{
		ExitCode: result.ExitCode,
	}

	// (1) Primary caldera_invocation finding.
	out.Findings = append(out.Findings, wrapper.Finding{
		Kind:        "caldera_invocation",
		Asset:       target,
		Severity:    "info",
		Title:       "Caldera ability invoked: " + ability.Name,
		Description: fmt.Sprintf("Caldera %s (ATT&CK %s) executed against %s via MCP", ability.Name, ability.TechniqueID, target),
		Detail: map[string]any{
			"ability_id":       ability.ID,
			"ability_name":     ability.Name,
			"caldera_executor": ability.Executor,
			"target":           target,
			"exit_code":        result.ExitCode,
			"duration_ms":      durationMS,
			"stdout_preview":   stdoutPreview,
			"stderr_preview":   truncate(result.Stderr, 1500),
		},
	})

	// (2) ATT&CK reference finding -- federal-defensible per-step
	// technique attribution. Auditors filter findings by Kind=attck_reference
	// to build the technique-coverage matrix automatically.
	if ability.TechniqueID != "" {
		out.Findings = append(out.Findings, wrapper.Finding{
			Kind:     "attck_reference",
			Asset:    target,
			Severity: "info",
			Title:    fmt.Sprintf("ATT&CK %s (%s) referenced", ability.TechniqueID, ability.Tactic),
			Detail: map[string]any{
				"technique_id": ability.TechniqueID,
				"tactic":       ability.Tactic,
				"source":       "caldera-mcp",
				"ability_id":   ability.ID,
			},
		})
	}

	// (3) shell_exec_output-shaped finding so existing extraction
	// passes pick up flags / banners without special-casing Caldera.
	out.Findings = append(out.Findings, wrapper.Finding{
		Kind:     "shell_exec_output",
		Asset:    target,
		Severity: "info",
		Title:    "caldera stdout preview",
		Detail: map[string]any{
			"binary":         "caldera:" + ability.Name,
			"target":         target,
			"exit_code":      result.ExitCode,
			"stdout":         result.Stdout,
			"stdout_preview": stdoutPreview,
			"source":         "caldera-mcp",
		},
	})

	return out, nil
}

// platformMatches returns true if want is in haves (case-insensitive
// substring match -- caldera platform labels vary in casing).
func platformMatches(haves []string, want string) bool {
	if want == "" {
		return true
	}
	wantLower := lowerASCII(want)
	for _, h := range haves {
		if lowerASCII(h) == wantLower {
			return true
		}
	}
	return false
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...[truncated]"
}
