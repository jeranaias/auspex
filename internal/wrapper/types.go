// Package wrapper defines the auspex tool wrapper interface and ships
// the v0.1 wrapper inventory.
//
// A Wrapper adapts an offensive tool (or a synthetic stand-in) to a
// strict typed interface that the auspex orchestrator can invoke under
// gate-enforced policy. Each wrapper declares its risk tier, category,
// expected duration, and side effects, so the gate can refuse or
// escalate before invocation rather than after.
//
// v0.1 ships the synthetic wrapper (deterministic; no system deps) for
// testing the full chain. Real wrappers (nmap, BloodHound, NetExec,
// Sliver, etc.) follow the same interface and ship in subsequent PRs.
package wrapper

import (
	"context"
	"time"
)

// SchemaVersion is the wrapper schema version this package implements.
const SchemaVersion = 1

// Invocation is the input to a wrapper's Execute call.
type Invocation struct {
	// EngagementID is the engagement under which this invocation runs.
	// Used for evidence routing and audit cross-reference.
	EngagementID string

	// InvocationID is a unique identifier (set by the orchestrator).
	InvocationID string

	// Target is the asset being addressed.
	Target string

	// Params are wrapper-specific typed parameters.
	Params map[string]any

	// Operator identifies the operator on whose behalf this invocation runs.
	Operator string

	// EvidenceDir is the directory where the wrapper should write output
	// files. The orchestrator creates this; the wrapper writes inside.
	EvidenceDir string

	// Timeout caps the wrapper's runtime. Zero means default per-wrapper.
	Timeout time.Duration
}

// Output is the structured result of a wrapper invocation.
type Output struct {
	// ExitCode is the underlying tool's exit code (0 = success).
	// Wrappers without an underlying process use 0 for success, nonzero
	// for synthetic failure.
	ExitCode int

	// Duration is wall-clock invocation time.
	Duration time.Duration

	// StartedAt and CompletedAt are the bounds of the invocation.
	StartedAt   time.Time
	CompletedAt time.Time

	// Findings is structured per-wrapper output. Schema is wrapper-specific
	// but follows a few conventions documented per-wrapper.
	Findings []Finding

	// Stderr capture; truncated to MaxOutputBytes.
	Stderr string

	// SideEffects names categories of state the wrapper changed on the
	// target (e.g., "target_traffic", "logged_in_target_firewall").
	// Used by audit and by the cleanup_required machinery.
	SideEffects []string
}

// Finding is one structured discovery from a wrapper.
type Finding struct {
	Kind        string         `yaml:"kind"`              // e.g., "open_port", "service", "vulnerability"
	Asset       string         `yaml:"asset"`             // address, URL, etc.
	Severity    string         `yaml:"severity,omitempty"` // info | low | medium | high | critical
	Title       string         `yaml:"title,omitempty"`
	Description string         `yaml:"description,omitempty"`
	Detail      map[string]any `yaml:"detail,omitempty"`
}

// Wrapper is the interface every tool wrapper implements.
type Wrapper interface {
	// Name returns the wrapper identifier (e.g., "synthetic_recon").
	Name() string

	// Description returns a short human-readable description.
	Description() string

	// RiskTier declares the wrapper's risk tier (T0..T7).
	RiskTier() string

	// Category declares which test category this wrapper falls under.
	Category() string

	// BurnClass declares detectability against an EDR class.
	BurnClass() string

	// SideEffectsDeclared returns the side-effect categories this
	// wrapper may produce. Used at policy-load time to validate the
	// wrapper against the engagement's permitted side-effects.
	SideEffectsDeclared() []string

	// Validate inspects the Invocation params and returns an error if
	// the wrapper cannot run with them.
	Validate(inv Invocation) error

	// Execute runs the wrapper. Implementations must respect ctx for
	// cancellation/timeout. They must write evidence files into
	// inv.EvidenceDir and return structured Output.
	Execute(ctx context.Context, inv Invocation) (*Output, error)
}

// MaxOutputBytes caps stderr capture per invocation; longer output is
// truncated with a note. Prevents runaway memory use.
const MaxOutputBytes = 256 * 1024
