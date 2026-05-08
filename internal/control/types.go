// Package control implements the auspex HTTP control plane.
//
// The control plane wraps the engagement state machine, audit chain,
// and gate as a network service. It is the foundation for multi-operator
// deployment, web console, and agent orchestrator integration.
//
// API style: REST + JSON over HTTPS (TLS in production; plain HTTP for
// dev). Bearer-token auth for v0.1; OIDC + WebAuthn for production.
//
// Endpoints:
//
//	GET  /healthz                           — liveness check
//	GET  /v1/version                        — version + build info
//	POST /v1/engagements                    — create engagement from signed policy
//	GET  /v1/engagements                    — list engagements
//	GET  /v1/engagements/{id}               — read one engagement
//	POST /v1/engagements/{id}/transition    — state transition
//	POST /v1/engagements/{id}/evaluate      — gate evaluation against engagement policy
package control

import "time"

// CreateEngagementRequest creates a new engagement record from a signed
// signet policy. The policy is provided inline (PolicyContent) for HTTP
// callers; an alternative server-side path mode (PolicyPath) is supported
// for callers that have already placed the policy on the server filesystem.
type CreateEngagementRequest struct {
	// PolicyContent is the YAML serialization of the signed engagement.signet.yaml.
	// Mutually exclusive with PolicyPath; one must be provided.
	PolicyContent string `json:"policy_content,omitempty"`

	// PolicyPath is a server-relative path to the signed policy file.
	PolicyPath string `json:"policy_path,omitempty"`
}

// EngagementResponse is the JSON projection of an engagement record.
type EngagementResponse struct {
	ID              string    `json:"id"`
	State           string    `json:"state"`
	PolicyHash      string    `json:"policy_hash"`
	PolicySignature string    `json:"policy_signature"`
	PolicySignedBy  string    `json:"policy_signed_by"`
	PolicyVersion   int       `json:"policy_version"`
	CreatedAt       time.Time `json:"created_at"`
	StateChangedAt  time.Time `json:"state_changed_at"`
}

// EngagementListResponse wraps a list of engagements.
type EngagementListResponse struct {
	Engagements []EngagementResponse `json:"engagements"`
}

// TransitionRequest moves an engagement between states.
type TransitionRequest struct {
	To     string `json:"to"`               // target state
	Actor  string `json:"actor,omitempty"`  // operator identity; falls back to auth context if empty
	Reason string `json:"reason,omitempty"` // free-form; required for pause/close
}

// EvaluateRequest asks the gate for a decision on a target/tool combination.
type EvaluateRequest struct {
	Target          string `json:"target"`
	Tool            string `json:"tool,omitempty"`
	Action          string `json:"action,omitempty"`
	Category        string `json:"category,omitempty"`
	RiskTier        string `json:"risk_tier,omitempty"`
	Classification  string `json:"classification,omitempty"`
	CallerClearance string `json:"caller_clearance,omitempty"`

	// Commitments carries operator commitment receipts (YAML-serialized strings)
	// that may satisfy HITL or dual-control escalations.
	Commitments []string `json:"commitments,omitempty"`

	// At overrides the evaluation time (RFC3339); zero means now.
	// Useful for replay or "what would happen at time X" planning.
	At time.Time `json:"at,omitempty"`
}

// EvaluateResponse carries the gate's decision.
type EvaluateResponse struct {
	Decision    string         `json:"decision"`     // allow | refuse | escalate
	Reason      string         `json:"reason"`
	Check       string         `json:"check"`
	Detail      map[string]any `json:"detail,omitempty"`
	EvaluatedAt time.Time      `json:"evaluated_at"`
}

// VersionResponse is the /v1/version payload.
type VersionResponse struct {
	Version   string `json:"version"`
	GoVersion string `json:"go_version,omitempty"`
}

// HealthResponse is the /healthz payload.
type HealthResponse struct {
	Status string `json:"status"`
}

// ErrorResponse is the structured error returned by the API.
type ErrorResponse struct {
	Error   string `json:"error"`             // machine-readable code
	Message string `json:"message,omitempty"` // human-readable detail
}
