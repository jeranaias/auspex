// Package audit implements the auspex tamper-evident audit chain.
//
// Every consequential decision in an engagement — admission check outcomes,
// inspection events, tool-call commitments, finding registrations,
// amendment lifecycle — produces an Entry. Entries are linked via
// HMAC-SHA256: each entry's HMAC depends on the prior entry's HMAC, so
// any tampering with a row breaks its own HMAC AND every subsequent
// entry's link.
//
// Chains are stored as JSONL (one Entry per line). Storage backends are
// pluggable; v0.1 ships the file backend.
//
// See docs/04-SIGNET-INTEGRATION.md "Audit chain integration" for the
// specification this package implements.
package audit

import (
	"encoding/json"
	"time"
)

// SchemaVersion is the audit entry schema version this package implements.
const SchemaVersion = 1

// Stage enumerates signet pipeline stages an entry may correspond to.
type Stage string

// Recognized stage values.
const (
	StageAdmission  Stage = "ADMISSION"
	StageInspection Stage = "INSPECTION"
	StageCommitment Stage = "COMMITMENT"
	StageRecord     Stage = "RECORD"
)

// Outcome enumerates check outcomes recorded in entries.
type Outcome string

// Recognized outcomes.
const (
	OutcomeAllow    Outcome = "allow"
	OutcomeRefuse   Outcome = "refuse"
	OutcomeEscalate Outcome = "escalate"
	OutcomeRecord   Outcome = "record"
)

// Kind names a high-level event class. Free-form to allow project
// evolution; recognized values include kind="amendment_*", kind="state_change",
// kind="tool_invocation", kind="finding_registered", etc.
type Kind string

// Standard kinds.
const (
	KindCheckResult       Kind = "check_result"
	KindToolInvocation    Kind = "tool_invocation"
	KindFindingRegistered Kind = "finding_registered"
	KindStateTransition   Kind = "state_transition"
	KindAmendmentProposed Kind = "amendment_proposed"
	KindAmendmentApplied  Kind = "amendment_applied"
	// KindFlagCaptured marks a first-class CTF-flag capture in the
	// chain. The corresponding ctf_flag finding is still recorded
	// separately as KindFindingRegistered; this entry hoists the
	// capture into a top-level, auditor-visible hero event so
	// auspex-audit summarize / federal review can report "engagement
	// captured N flags" without walking every finding's detail.kind.
	// Detail carries: {flag, tool, target, step_id, evidence_class}.
	KindFlagCaptured Kind = "flag_captured"
)

// Entry is one row in an audit chain.
//
// The combination of (Sequence, ThisHMAC, PrevHMAC) forms the chain link.
// All other fields are the substantive content the HMAC covers.
type Entry struct {
	SchemaVersion int       `json:"schema_version"`
	Sequence      uint64    `json:"sequence"`
	PrevHMAC      string    `json:"prev_hmac"` // hex; empty for genesis
	ThisHMAC      string    `json:"this_hmac"` // hex
	Timestamp     time.Time `json:"timestamp"`
	EngagementID  string    `json:"engagement_id"`

	Kind           Kind    `json:"kind"`
	Stage          Stage   `json:"stage,omitempty"`
	Check          string  `json:"check,omitempty"`
	Outcome        Outcome `json:"outcome,omitempty"`
	Classification string  `json:"classification,omitempty"`

	// PolicyVersionAtEval records which policy version this entry was
	// evaluated under. Set by AmendmentInFlightCheck on tool-call entries.
	PolicyVersionAtEval string `json:"policy_version_at_eval,omitempty"`

	// AmendmentID is set on amendment_* kind entries.
	AmendmentID string `json:"amendment_id,omitempty"`

	// Detail is free-form structured context. Encoded as canonical JSON for HMAC computation.
	Detail map[string]any `json:"detail,omitempty"`
}

// canonicalContent returns the bytes covered by ThisHMAC.
//
// The HMAC is computed over PrevHMAC || canonical_json(content), where
// content is the entry with ThisHMAC zeroed. This means tampering with
// any field except ThisHMAC itself breaks the HMAC; tampering with
// ThisHMAC is detected by comparison against the recomputed value.
func (e *Entry) canonicalContent() ([]byte, error) {
	clone := *e
	clone.ThisHMAC = ""
	return json.Marshal(&clone)
}
