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
	"fmt"
	"strings"
	"time"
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
	Decision   Decision
	Reason     string         // short reason code, e.g., "OOS_NETWORK_REFUSAL"
	Check      string         // which check produced the decision
	Detail     map[string]any // free-form context for audit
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

	// At is the request time. Zero means "now".
	At time.Time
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
)

// classifyTarget peeks at a target string to decide which kind it is.
// Used by checks that need to dispatch on representation (e.g., CIDR
// containment vs domain matching).
func classifyTarget(s string) targetKind {
	if strings.Contains(s, "://") {
		return targetURL
	}
	if strings.Contains(s, "/") {
		// Has a slash but no scheme; treat as CIDR.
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
