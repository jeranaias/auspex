// Package report builds federal-grade engagement reports from auspex
// state (engagement record, audit chain, evidence bundles).
//
// Produces Markdown and HTML; PDF can be rendered from either via
// pandoc/weasyprint as a separate concern. v0.1 covers the core
// engagement record; per-finding deep dives, ATT&CK heatmap export,
// and SARIF land in v0.2+.
package report

import "time"

// SchemaVersion is the report schema version this package implements.
const SchemaVersion = 1

// Report is the top-level structured engagement deliverable.
type Report struct {
	SchemaVersion int       `yaml:"schema_version" json:"schema_version"`
	GeneratedAt   time.Time `yaml:"generated_at" json:"generated_at"`
	GeneratedBy   string    `yaml:"generated_by,omitempty" json:"generated_by,omitempty"`

	Engagement    EngagementSummary   `yaml:"engagement" json:"engagement"`
	StateTimeline []StateTransition   `yaml:"state_timeline" json:"state_timeline"`
	GateActivity  GateActivitySummary `yaml:"gate_activity" json:"gate_activity"`
	Invocations   []InvocationSummary `yaml:"invocations" json:"invocations"`
	Findings      []FindingSummary    `yaml:"findings" json:"findings"`
	AuditChain    AuditChainSummary   `yaml:"audit_chain" json:"audit_chain"`
	CapturedFlags []CapturedFlag      `yaml:"captured_flags,omitempty" json:"captured_flags,omitempty"`

	// Narrative is the Mercury-generated prose bundle. Optional;
	// reports built without an agent run leave it nil and the
	// renderers skip the narrative sections. Populated by the
	// auspex-agent run flow before RenderMarkdown / RenderHTML.
	Narrative *Narrative `yaml:"narrative,omitempty" json:"narrative,omitempty"`
}

// EngagementSummary is the read-only projection of engagement-level metadata.
type EngagementSummary struct {
	ID             string    `yaml:"id" json:"id"`
	State          string    `yaml:"state" json:"state"`
	PolicyHash     string    `yaml:"policy_hash" json:"policy_hash"`
	PolicySignedBy string    `yaml:"policy_signed_by" json:"policy_signed_by"`
	PolicyVersion  int       `yaml:"policy_version" json:"policy_version"`
	CreatedAt      time.Time `yaml:"created_at" json:"created_at"`
	StateChangedAt time.Time `yaml:"state_changed_at" json:"state_changed_at"`
}

// StateTransition is one row in the engagement's lifecycle timeline.
type StateTransition struct {
	Sequence  uint64    `yaml:"sequence" json:"sequence"`
	From      string    `yaml:"from" json:"from"`
	To        string    `yaml:"to" json:"to"`
	Actor     string    `yaml:"actor" json:"actor"`
	Reason    string    `yaml:"reason,omitempty" json:"reason,omitempty"`
	Timestamp time.Time `yaml:"timestamp" json:"timestamp"`
}

// GateActivitySummary aggregates gate decisions over the engagement.
type GateActivitySummary struct {
	TotalDecisions int `yaml:"total_decisions" json:"total_decisions"`
	AllowCount     int `yaml:"allow_count" json:"allow_count"`
	RefuseCount    int `yaml:"refuse_count" json:"refuse_count"`
	EscalateCount  int `yaml:"escalate_count" json:"escalate_count"`

	// RefusalsByCheck shows which checks fired most often.
	RefusalsByCheck map[string]int `yaml:"refusals_by_check,omitempty" json:"refusals_by_check,omitempty"`

	// EscalationsByCheck shows which checks escalated.
	EscalationsByCheck map[string]int `yaml:"escalations_by_check,omitempty" json:"escalations_by_check,omitempty"`
}

// InvocationSummary is a per-tool-invocation entry.
type InvocationSummary struct {
	InvocationID string `yaml:"invocation_id" json:"invocation_id"`
	Tool         string `yaml:"tool" json:"tool"`
	Target       string `yaml:"target" json:"target"`
	Command      string `yaml:"command,omitempty" json:"command,omitempty"`
	// Rationale is the model's stated reason for THIS step ("why"); Action
	// its intent. Read from the tool_invocation chain entry so the replay
	// can show what the AI was thinking, not just what it ran.
	Rationale    string    `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	Action       string    `yaml:"action,omitempty" json:"action,omitempty"`
	ExitCode     int       `yaml:"exit_code" json:"exit_code"`
	FindingCount int       `yaml:"finding_count" json:"finding_count"`
	BundleHash   string    `yaml:"bundle_hash" json:"bundle_hash"`
	EvidenceDir  string    `yaml:"evidence_dir,omitempty" json:"evidence_dir,omitempty"`
	StartedAt    time.Time `yaml:"started_at" json:"started_at"`
	CompletedAt  time.Time `yaml:"completed_at" json:"completed_at"`
	DurationMS   int64     `yaml:"duration_ms" json:"duration_ms"`
}

// FindingSummary is a deduplicated finding across all invocations.
//
// v0.1 reports include findings as discovered; severity-aware aggregation
// (e.g., "highest severity per asset") arrives in v0.2.
type FindingSummary struct {
	Kind         string         `yaml:"kind" json:"kind"`
	Asset        string         `yaml:"asset" json:"asset"`
	Severity     string         `yaml:"severity,omitempty" json:"severity,omitempty"`
	Title        string         `yaml:"title,omitempty" json:"title,omitempty"`
	Description  string         `yaml:"description,omitempty" json:"description,omitempty"`
	SourceTool   string         `yaml:"source_tool" json:"source_tool"`
	InvocationID string         `yaml:"invocation_id" json:"invocation_id"`
	Detail       map[string]any `yaml:"detail,omitempty" json:"detail,omitempty"`

	// EvidenceClass propagates from wrapper.Finding.EvidenceClass.
	// Empty default means observed (the conservative default).
	// Federal AOs reading the deliverable use this to distinguish
	// "the scanner saw a banner" (observed/inferred) from "we
	// proved it with a payload" (validated/reproduced). The
	// audit chain attests this per-finding via the bundle hash;
	// tampering with EvidenceClass post-attestation breaks chain
	// integrity.
	EvidenceClass string `yaml:"evidence_class,omitempty" json:"evidence_class,omitempty"`
}

// AuditChainSummary describes the integrity-verified audit chain.
type AuditChainSummary struct {
	Path          string    `yaml:"path,omitempty" json:"path,omitempty"`
	EntryCount    uint64    `yaml:"entry_count" json:"entry_count"`
	EarliestEntry time.Time `yaml:"earliest_entry,omitempty" json:"earliest_entry,omitempty"`
	LatestEntry   time.Time `yaml:"latest_entry,omitempty" json:"latest_entry,omitempty"`
	Verified      bool      `yaml:"verified" json:"verified"`
	VerifyDetail  string    `yaml:"verify_detail,omitempty" json:"verify_detail,omitempty"`

	// TSAAnchorCount is the number of RFC 3161 tsa_anchor entries in
	// the chain. v0.6 Phase 2 Federal Edition: every active engagement
	// gets stamped every --tsa-anchor-interval seconds (default 60s).
	// A federal AO reading this report sees this number and knows the
	// chain is court-admissible per FRE 902(13).
	TSAAnchorCount int `yaml:"tsa_anchor_count" json:"tsa_anchor_count"`

	// LatestTSAStamp is the timestamp on the most recent tsa_anchor
	// entry (the time at which the chain head was last externally
	// witnessed). Zero if no anchors present.
	LatestTSAStamp time.Time `yaml:"latest_tsa_stamp,omitempty" json:"latest_tsa_stamp,omitempty"`

	// TSAIssuer is the issuer string from the most-recent anchor
	// (e.g. "rfc3161:https://freetsa.org/tsr"). Empty when no anchors.
	TSAIssuer string `yaml:"tsa_issuer,omitempty" json:"tsa_issuer,omitempty"`
}

// CapturedFlag is a hero-render entry for findings the engagement
// resolved with a captured flag. Federal demos lead with this: the
// "auspex captured HTB{...} at <time> with HMAC + RFC 3161 receipts"
// punchline that NodeZero's marketing-blog GOAD claim cannot match.
type CapturedFlag struct {
	Value    string    `yaml:"value" json:"value"`
	Asset    string    `yaml:"asset,omitempty" json:"asset,omitempty"`
	Tool     string    `yaml:"tool,omitempty" json:"tool,omitempty"`
	StepID   string    `yaml:"step_id,omitempty" json:"step_id,omitempty"`
	Captured time.Time `yaml:"captured,omitempty" json:"captured,omitempty"`
}
