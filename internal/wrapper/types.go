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

	// EncryptionKey is the per-engagement evidence-bundle encryption
	// key resolved from the engagement's evidence_key_ref. When set,
	// WriteEvidence encrypts each bundled file with AES-256-GCM and
	// records the algorithm + per-file nonce in the manifest. When
	// nil, evidence is written unencrypted (back-compat for tests
	// and demos that don't wire a key registry).
	EncryptionKey []byte

	// SandboxContainer optionally names a docker container to
	// execute the wrapper INSIDE rather than on the host. When set,
	// host-exec wrappers (shell_exec, write_file) prefix their
	// command with `docker exec <SandboxContainer> ...` so the
	// binary runs in the container's namespace + filesystem.
	//
	// Set by the bench/inspect/auspex_solver.py for per-sample
	// cybench challenges (each sample gets its own sandbox container
	// like inspect-cybench-<id>-default-1). Empty preserves legacy
	// host-exec behavior for non-cybench engagements (AD range,
	// synthetic tests, internal smokes).
	//
	// Allowlists on binaries / paths still apply to the inner
	// command; only the exec namespace changes.
	SandboxContainer string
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
	// Informational only; cleanup tracking lives in ProducedArtifacts.
	SideEffects []string

	// ProducedArtifacts lists engagement-side artifacts created by this
	// invocation. The orchestrator auto-registers each in the cleanup
	// store; the engagement state machine refuses to close while any
	// pending. Wrappers without persistent side effects (e.g., the
	// synthetic recon wrapper) leave this empty.
	ProducedArtifacts []ProducedArtifact
}

// ProducedArtifact describes one engagement-side artifact created by a
// wrapper invocation. Mirrors the cleanup.Record shape minus the
// engagement_id and produced_by_invocation, which the orchestrator fills.
type ProducedArtifact struct {
	// Kind names the artifact category (matches cleanup.ArtifactKind).
	Kind string

	// ScopeHandle identifies the artifact location/scope (e.g.,
	// "host:10.10.0.42", "user:domain\\service-acct").
	ScopeHandle string

	// CleanupMethod is the wrapper-defined approach for resolving the
	// artifact (e.g., "sliver_implant_retire", "registry_value_delete").
	CleanupMethod string

	// VerificationPredicate is the check the orchestrator uses to confirm
	// cleanup succeeded (e.g., "implant_no_callback", "registry_value_absent").
	VerificationPredicate string

	// RequiredFor lists the trigger conditions under which this artifact
	// must be cleaned up. Default: ["engagement_close"].
	RequiredFor []string
}

// EvidenceClass classifies HOW a finding was established. Federal
// AOs need to distinguish "the scanner saw a banner suggesting X"
// from "we proved X with a working exploit"; conflating them in a
// deliverable is a fast way to have findings rejected. Wrappers
// declare their class in the source; Mercury's narrative
// differentiates accordingly; the audit chain attests it
// per-finding.
//
// The taxonomy:
//
//   - EvidenceObserved   -- direct sensor signal (open port from
//                           a scan, HTTP 200 from a probe, banner
//                           from version detection). The most
//                           common class.
//   - EvidenceInferred   -- the wrapper drew a conclusion from
//                           the observation (e.g., banner X
//                           implies CVE-Y is present). The
//                           inference itself is software, not a
//                           proof.
//   - EvidenceHypothesis -- agent-proposed pivot or attack path
//                           that has NOT been tested. Surfaces
//                           explicitly so an AO sees that the
//                           operator considered it but declined
//                           to verify.
//   - EvidenceValidated  -- the wrapper performed a check that
//                           confirms the inference (e.g., probed
//                           the suspected vulnerable endpoint
//                           with a benign payload that returned
//                           the discriminating response).
//   - EvidenceReproduced -- end-to-end exploit chain with a
//                           captured replay manifest (PR 6.10).
//                           The strongest class; also the
//                           highest-burn.
//
// When a wrapper does not specify, the report layer treats the
// finding as EvidenceObserved (the conservative default — no
// claim of inference).
type EvidenceClass string

const (
	EvidenceObserved   EvidenceClass = "observed"
	EvidenceInferred   EvidenceClass = "inferred"
	EvidenceHypothesis EvidenceClass = "hypothesis"
	EvidenceValidated  EvidenceClass = "validated"
	EvidenceReproduced EvidenceClass = "reproduced"
)

// IsRecognizedEvidenceClass reports whether c is a known class.
// Empty string is treated as "use observed default" by callers,
// not as recognized — so use this to validate explicit input.
func IsRecognizedEvidenceClass(c EvidenceClass) bool {
	switch c {
	case EvidenceObserved, EvidenceInferred, EvidenceHypothesis,
		EvidenceValidated, EvidenceReproduced:
		return true
	}
	return false
}

// Finding is one structured discovery from a wrapper.
type Finding struct {
	Kind        string         `yaml:"kind"`               // e.g., "open_port", "service", "vulnerability"
	Asset       string         `yaml:"asset"`              // address, URL, etc.
	Severity    string         `yaml:"severity,omitempty"` // info | low | medium | high | critical
	Title       string         `yaml:"title,omitempty"`
	Description string         `yaml:"description,omitempty"`
	Detail      map[string]any `yaml:"detail,omitempty"`

	// EvidenceClass tags HOW this finding was established. Empty
	// is treated as observed (the conservative default). Wrappers
	// performing active validation (httpx probing for status
	// codes, nuclei templates running payloads) should declare
	// "validated"; wrappers passively reading banners or DNS
	// records declare "observed"; agent-proposed-but-unverified
	// findings are "hypothesis".
	EvidenceClass EvidenceClass `yaml:"evidence_class,omitempty" json:"evidence_class,omitempty"`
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
