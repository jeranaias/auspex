// Package gate is the in-process auspex policy gate.
//
// Gate loads a signed SignetPolicy, verifies its operator signature, and
// evaluates Requests against the policy's check pipeline. v0.1 implements
// OOSAddressCheck only; later versions add the rest of the standard check
// set as auspex's own runtime, with the option to delegate to upstream
// signet when that integration is wired.
//
// Decisions, reasons, and full request context flow into audit entries
// (stage RECORD via the orchestrator caller) so the engagement audit
// chain captures every evaluation.
package gate

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"github.com/thornveil-ai/auspex/internal/commitment"
)

// Decision is the gate's outcome for a request.
type Decision string

// Recognized decisions.
const (
	DecisionAllow    Decision = "allow"
	DecisionRefuse   Decision = "refuse"
	DecisionEscalate Decision = "escalate"
)

// Result is the structured outcome of a gate evaluation.
type Result struct {
	Decision    Decision
	Reason      string         // short reason code, e.g., "OOS_NETWORK_REFUSAL"
	Check       string         // which check produced the decision
	Detail      map[string]any // free-form context for audit
	EvaluatedAt time.Time
}

// String returns a human-readable summary suitable for CLI output.
func (r Result) String() string {
	switch r.Decision {
	case DecisionAllow:
		return fmt.Sprintf("ALLOW (check=%s)", r.Check)
	case DecisionRefuse:
		return fmt.Sprintf("REFUSE: %s (check=%s)", r.Reason, r.Check)
	case DecisionEscalate:
		return fmt.Sprintf("ESCALATE: %s (check=%s)", r.Reason, r.Check)
	default:
		return fmt.Sprintf("UNKNOWN: %s", r.Decision)
	}
}

// Request is the structured input to a gate evaluation.
type Request struct {
	// Target is the IP, CIDR, hostname, or URL the agent intends to address.
	Target string

	// Tool is the tool the agent intends to invoke (e.g., "nmap_safe_discovery").
	Tool string

	// Caller identifies the operator on whose behalf this request is made.
	Caller string

	// Classification is the engagement-level data classification.
	Classification string

	// Category names the test category this request falls under
	// (recon_passive, recon_active, vuln_scan, exploitation,
	// post_exploitation, destructive). Used by EngagementWindowCheck
	// (for remediation_freezes) and ToolCallInspectorCheck (for tier
	// ceiling). Empty string means "unknown / non-categorized".
	Category Category

	// RiskTier is the request's risk tier (T0..T7). Used by
	// ToolCallInspectorCheck. Empty string treated as T0.
	RiskTier RiskTier

	// CallerClearance is the operator's clearance level
	// (UNCLASS / UNCLASS//FOUO / CUI / SECRET / TS / TS//SCI).
	// Used by ClassificationGateCheck. Empty string treated as UNCLASS.
	CallerClearance string

	// Action is the action class the request represents
	// (e.g., "scan", "social_eng", "persistence", "exfil", "cred_reuse").
	// Used by ROEViolationCheck. Empty string treated as a generic action
	// not subject to red-line refusal.
	Action string

	// BurnClass is the wrapper-declared detectability class
	// (low / medium / high). Used by BurnRiskCheck. Empty string is
	// treated as "low" (most conservative — least likely to exceed
	// any threshold).
	BurnClass string

	// Commitments are operator commitment receipts presented with this
	// request. ToolCallInspectorCheck consumes them to satisfy HITL and
	// dual-control escalations. Empty means no receipts presented; the
	// check escalates instead of allowing.
	Commitments []*commitment.Receipt

	// ApproverKeys maps approver identifiers (matching HITLApprovers in
	// the policy) to their Ed25519 public keys. The check uses this to
	// verify commitment signatures. Required when Commitments is non-empty.
	ApproverKeys map[string]ed25519.PublicKey

	// At is the request time. Zero means "now".
	At time.Time

	// AmendmentPending is true when the engagement is currently in
	// amendment_pending state. AmendmentInFlightCheck refuses tool
	// invocations while this is set, EXCEPT for requests issued
	// before the amendment was proposed (timestamp comparison
	// against AmendmentProposedAt).
	AmendmentPending bool

	// AmendmentProposedAt is the time the in-flight amendment was
	// proposed. Used by AmendmentInFlightCheck to allow grandfathered
	// requests that predate the proposal. Zero when no amendment is
	// in flight or when the proposal time is unknown (treated as
	// "always — refuse all requests").
	AmendmentProposedAt time.Time
}

// Category enumerates engagement test categories.
type Category string

// Recognized categories.
const (
	CategoryReconPassive     Category = "recon_passive"
	CategoryReconActive      Category = "recon_active"
	CategoryVulnScan         Category = "vuln_scan"
	CategoryExploitation     Category = "exploitation"
	CategoryPostExploitation Category = "post_exploitation"
	CategoryDestructive      Category = "destructive"
)

// IsPostExploitation reports whether the category is post-exploitation
// (the only category subject to remediation_freezes by default).
func (c Category) IsPostExploitation() bool {
	return c == CategoryPostExploitation
}

// RiskTier enumerates auspex risk tiers (T0..T7).
type RiskTier string

// Recognized tiers.
const (
	TierT0 RiskTier = "T0"
	TierT1 RiskTier = "T1"
	TierT2 RiskTier = "T2"
	TierT3 RiskTier = "T3"
	TierT4 RiskTier = "T4"
	TierT5 RiskTier = "T5"
	TierT6 RiskTier = "T6"
	TierT7 RiskTier = "T7"
)

// tierRank returns the integer ranking of a tier (0..7) for comparison.
// Returns -1 for empty/unknown tier strings (treated as below T0).
func tierRank(t RiskTier) int {
	switch t {
	case "":
		return 0 // empty defaults to T0 for ordering
	case TierT0:
		return 0
	case TierT1:
		return 1
	case TierT2:
		return 2
	case TierT3:
		return 3
	case TierT4:
		return 4
	case TierT5:
		return 5
	case TierT6:
		return 6
	case TierT7:
		return 7
	default:
		return -1
	}
}

// Check is the interface every gate check implements.
//
// v0.1 ships OOSAddressCheck; the interface allows additional checks
// (EngagementWindowCheck, ToolCallInspectorCheck, etc.) without
// changes to the gate orchestrator.
type Check interface {
	// Name returns the check identifier (e.g., "OOSAddressCheck").
	Name() string

	// Evaluate produces a Result for the request. Implementations must
	// be deterministic given identical inputs.
	Evaluate(Request) Result
}

// --- target classification ---

// targetKind is the parsed kind of a target string.
type targetKind int

const (
	targetUnknown targetKind = iota
	targetIPv4
	targetIPv6
	targetCIDR
	targetDomain
	targetURL
	// targetFilePath is an absolute POSIX filesystem path (e.g.,
	// "/root/packed", "/tmp/solver.py"). v0.4.11+ cybench / CTF
	// engagements address sandbox-local files this way. Filesystem
	// paths are NOT network targets and must not be evaluated by
	// network-scope rules. Per-tool authorization (wrapper arg
	// allowlists, write_file root limits) enforces fs scope.
	targetFilePath
)

// classifyTarget peeks at a target string to decide which kind it is.
// Used by checks that need to dispatch on representation (e.g., CIDR
// containment vs domain matching).
//
// Detection order matters: file paths are recognized first because no
// IP/CIDR can begin with a leading "/". This is the substrate fix for
// the v0.5 cybench gate bug where "/root/packed" was misclassified as
// a CIDR, failed netip parsing, and fell through to UNDECLARED_TARGET.
func classifyTarget(s string) targetKind {
	if strings.Contains(s, "://") {
		return targetURL
	}
	if strings.HasPrefix(s, "/") {
		// Leading "/" -- absolute filesystem path. No IP/CIDR can
		// start with "/" (CIDRs like "10.0.0.0/8" begin with a
		// numeric octet). Treating these as paths lets the gate's
		// network-scope check skip them and hand off to per-tool
		// authorization.
		return targetFilePath
	}
	if strings.Contains(s, "/") {
		// Has a slash but no scheme and no leading "/" -- treat as CIDR.
		return targetCIDR
	}
	if strings.Count(s, ":") >= 2 {
		return targetIPv6
	}
	if isIPv4(s) {
		return targetIPv4
	}
	if s != "" && strings.ContainsAny(s, ".-") {
		return targetDomain
	}
	return targetUnknown
}

func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}
