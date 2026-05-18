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
	EvidenceKeyRef  string    `json:"evidence_key_ref,omitempty"`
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
	Decision    string         `json:"decision"` // allow | refuse | escalate
	Reason      string         `json:"reason"`
	Check       string         `json:"check"`
	Detail      map[string]any `json:"detail,omitempty"`
	EvaluatedAt time.Time      `json:"evaluated_at"`
}

// InvokeRequest invokes a tool wrapper under gate-enforced policy.
//
// Process: server evaluates the request via the gate; on allow, the
// named wrapper executes; on refuse/escalate, no execution happens
// and the response carries the gate's reason.
type InvokeRequest struct {
	// Tool is the wrapper name (must be registered, e.g., "synthetic_recon").
	Tool string `json:"tool"`

	Target          string         `json:"target"`
	Action          string         `json:"action,omitempty"`
	Category        string         `json:"category,omitempty"`
	RiskTier        string         `json:"risk_tier,omitempty"`
	Classification  string         `json:"classification,omitempty"`
	CallerClearance string         `json:"caller_clearance,omitempty"`
	Commitments     []string       `json:"commitments,omitempty"` // YAML-serialized receipts
	Params          map[string]any `json:"params,omitempty"`
	At              time.Time      `json:"at,omitempty"`
}

// InvokeResponse carries gate decision + (on allow) wrapper execution result.
type InvokeResponse struct {
	// Decision is one of allow / refuse / escalate. Always populated.
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	Check    string `json:"check"`

	// Detail carries gate result detail (e.g., approver list on escalate,
	// rule that matched on refuse).
	Detail map[string]any `json:"detail,omitempty"`

	// Execution is populated only when Decision == "allow" and the
	// wrapper completed.
	Execution *InvokeExecution `json:"execution,omitempty"`
}

// InvokeExecution describes a completed wrapper invocation.
type InvokeExecution struct {
	InvocationID string    `json:"invocation_id"`
	ExitCode     int       `json:"exit_code"`
	DurationMS   int64     `json:"duration_ms"`
	FindingCount int       `json:"finding_count"`
	BundleHash   string    `json:"bundle_hash"`
	EvidenceDir  string    `json:"evidence_dir"`
	StartedAt    time.Time `json:"started_at"`
	CompletedAt  time.Time `json:"completed_at"`
	SideEffects  []string  `json:"side_effects,omitempty"`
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

// DetailedHealthResponse is the /v1/health payload — operator-facing
// observability surface for federal deployments. Returns counts +
// per-subsystem readiness without exposing engagement-specific detail
// (so it can be polled by external monitoring without leaking RoE).
type DetailedHealthResponse struct {
	Status    string                 `json:"status"`
	Version   string                 `json:"version"`
	Uptime    string                 `json:"uptime"`
	Engagements EngagementHealth     `json:"engagements"`
	Gates     GateCacheHealth        `json:"gates"`
	Audit     AuditHealth            `json:"audit"`
	Adapters  AdapterHealth          `json:"adapters"`
	Wrappers  WrapperHealth          `json:"wrappers"`
}

// EngagementHealth aggregates engagement-store counts.
type EngagementHealth struct {
	Total   int            `json:"total"`
	ByState map[string]int `json:"by_state,omitempty"`
}

// GateCacheHealth reports in-memory gate-cache occupancy + the
// persistent-cache backstop (v0.6 PR #109).
type GateCacheHealth struct {
	Cached            int  `json:"cached"`
	PersistentEnabled bool `json:"persistent_enabled"`
}

// AuditHealth surfaces audit-chain + RFC 3161 anchor stats.
type AuditHealth struct {
	AnchorLoopRunning bool   `json:"anchor_loop_running"`
	TSAConfigured     bool   `json:"tsa_configured"`
	TSAIssuer         string `json:"tsa_issuer,omitempty"`
}

// AdapterHealth aggregates interop adapter status.
type AdapterHealth struct {
	Caldera *CalderaAdapterHealth `json:"caldera,omitempty"`
	AGT     *AGTAdapterHealth     `json:"agt,omitempty"`
}

// CalderaAdapterHealth -- nil when the adapter is not configured.
type CalderaAdapterHealth struct {
	Configured     bool `json:"configured"`
	CatalogLoaded  bool `json:"catalog_loaded"`
	AbilityCount   int  `json:"ability_count"`
	UniqueTechIDs  int  `json:"unique_tech_ids"`
}

// AGTAdapterHealth -- nil when the adapter is not configured.
type AGTAdapterHealth struct {
	Configured bool  `json:"configured"`
	Submitted  int64 `json:"submitted"`
	Accepted   int64 `json:"accepted"`
	Rejected   int64 `json:"rejected"`
	Queued     int64 `json:"queued"`
	Failed     int64 `json:"failed"`
}

// WrapperHealth reports wrapper-registry size + names (sorted for
// stable diffability across requests).
type WrapperHealth struct {
	Count int      `json:"count"`
	Names []string `json:"names,omitempty"`
}

// ErrorResponse is the structured error returned by the API.
type ErrorResponse struct {
	Error   string `json:"error"`             // machine-readable code
	Message string `json:"message,omitempty"` // human-readable detail
}
