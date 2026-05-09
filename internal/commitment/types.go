// Package commitment implements operator commitment receipts.
//
// A commitment receipt is an Ed25519-signed authorization for a specific
// tool call that has been escalated by the gate (typically T4+ via
// HITL_REQUIRED or T5+ via DUAL_CONTROL_REQUIRED).
//
// Receipt binding: the receipt's RequestHash is the SHA-256 of a canonical
// form of the originating Request (target, tool, action, category, risk
// tier, classification, caller). A receipt cannot ratify a different
// request — the gate re-computes the hash and refuses on mismatch.
//
// For dual-control operations, two independent receipts from distinct
// approvers are required. The gate aggregates and validates both.
//
// See docs/04-SIGNET-INTEGRATION.md "HITLCommitmentCheck" for the
// architectural spec this package implements.
package commitment

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

// SchemaVersion is the receipt schema version this package implements.
const SchemaVersion = 1

// Receipt is an operator's signed authorization for a specific tool call.
type Receipt struct {
	SchemaVersion int    `yaml:"schema_version"`
	CommitmentID  string `yaml:"commitment_id"` // ULID-style identifier; unique per receipt

	EngagementID string `yaml:"engagement_id"`

	// RequestHash binds the receipt to a specific tool-call request.
	// Format: sha256:<hex>. Computed via HashRequest over a canonical
	// form of the request fields.
	RequestHash string `yaml:"request_hash"`

	// Substantive request fields, captured for audit and human review.
	// These are denormalized from the originating request so the receipt
	// is self-describing without requiring the request be re-presented
	// alongside.
	Action         string `yaml:"action,omitempty"`
	Category       string `yaml:"category,omitempty"`
	RiskTier       string `yaml:"risk_tier,omitempty"`
	Target         string `yaml:"target,omitempty"`
	Tool           string `yaml:"tool,omitempty"`
	Classification string `yaml:"classification,omitempty"`
	Caller         string `yaml:"caller,omitempty"`

	Reason string `yaml:"reason"` // operator's free-form justification for approval

	SignedBy  string    `yaml:"signed_by"`
	SignedAt  time.Time `yaml:"signed_at"`
	ExpiresAt time.Time `yaml:"expires_at"`

	Signature string `yaml:"signature,omitempty"` // ed25519:<base64url>; populated by Issue
}

// RequestSummary is a minimal projection of a tool-call request used for
// receipt binding. The same field set must be presented at gate evaluation
// time for the receipt's RequestHash to match.
//
// Mirrors gate.Request without the audit-only fields (Caller name, At
// timestamp); the receipt binds to the SUBSTANCE of the request, not to
// the precise time the request was made or the specific operator session.
type RequestSummary struct {
	EngagementID   string `yaml:"engagement_id"`
	Tool           string `yaml:"tool"`
	Target         string `yaml:"target"`
	Action         string `yaml:"action"`
	Category       string `yaml:"category"`
	RiskTier       string `yaml:"risk_tier"`
	Classification string `yaml:"classification"`
}

// HashRequest computes the canonical SHA-256 hash of a RequestSummary.
//
// The hash is the receipt's binding to a specific request. Two requests
// with the same substantive fields produce the same hash; two requests
// that differ in any field produce different hashes. This is how the
// gate refuses receipt reuse across calls.
func HashRequest(rs RequestSummary) (string, error) {
	canon, err := yaml.Marshal(&rs)
	if err != nil {
		return "", fmt.Errorf("marshal request summary: %w", err)
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// canonicalForSigning returns the bytes the Signature is computed over.
// Excludes Signature itself (which would be self-referential).
func (r *Receipt) canonicalForSigning() ([]byte, error) {
	clone := *r
	clone.Signature = ""
	return yaml.Marshal(&clone)
}
