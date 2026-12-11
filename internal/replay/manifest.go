// Package replay implements deterministic exploit-chain replay manifests.
//
// A ReplayManifest captures the ordered, structurally-relevant subset
// of an engagement's audit chain: the policy under which it ran, the
// tool invocations in the order they happened, the evidence bundle
// hashes the tools produced, and the findings registered against
// those bundles. Given the manifest, an external auditor can:
//
//  1. Verify that the recorded tool invocations actually appear in
//     the engagement's audit chain in the recorded order with the
//     recorded bundle hashes (Verify).
//
//  2. Re-run the same plan against the same scope under the same
//     policy to confirm the engagement is reproducible to the extent
//     the underlying targets remain in the same state (out-of-scope
//     for this MVP — see docs/REPLAY-MANIFEST.md).
//
// The MVP shipped here covers (1): structural verification against
// a live audit chain. (2) is a v1 deliverable.
//
// Why this matters: federal AOs accepting an autonomous offensive
// engagement want one thing more than anything else — the ability
// to independently re-derive the same conclusions. Replay manifests
// transform "trust our agent" into "verify our agent."
package replay

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/thornveil-ai/auspex/internal/audit"
)

// SchemaVersion is the manifest schema version this package emits.
const SchemaVersion = 1

// ManifestKind is the audit-Entry kind value used by replay-related
// records, if/when manifest construction itself is audited.
const ManifestKind audit.Kind = "replay_manifest"

// ToolInvocation is one recorded tool execution within an engagement.
//
// The fields here are the structurally-relevant subset of the
// underlying audit Entry — enough to re-run the same tool against
// the same target and re-derive the same bundle hash if the target
// has not changed.
type ToolInvocation struct {
	// Sequence is the audit-chain sequence number that recorded this
	// invocation. Stable across rebuilds.
	Sequence uint64 `json:"sequence"`

	// Timestamp from the audit chain entry.
	Timestamp time.Time `json:"timestamp"`

	// Tool is the wrapper tool name (e.g. "nmap", "nuclei").
	Tool string `json:"tool"`

	// InvocationID is the auspex-side identifier (matches the
	// "invocation_id" field stored in the audit Entry's Detail).
	InvocationID string `json:"invocation_id"`

	// CanonicalArgs is the canonical JSON of the args the tool was
	// invoked with. Two manifests built from the same chain produce
	// byte-equal CanonicalArgs.
	CanonicalArgs json.RawMessage `json:"canonical_args"`

	// BundleHash is the hex SHA-256 of the evidence bundle the tool
	// produced. Bundle hash is what Verify() re-derives from the
	// chain entry to confirm the manifest matches the chain.
	BundleHash string `json:"bundle_hash"`

	// EvidenceClass is the wrapper-declared default evidence class
	// for findings produced by this invocation, if recorded.
	EvidenceClass string `json:"evidence_class,omitempty"`
}

// FindingRef is a manifest-level pointer to a finding registered
// during the engagement. The full finding data lives in the report;
// the ref here proves it was tied to a specific invocation.
type FindingRef struct {
	Sequence      uint64 `json:"sequence"`
	InvocationID  string `json:"invocation_id"`
	Kind          string `json:"kind"`
	Asset         string `json:"asset"`
	EvidenceClass string `json:"evidence_class,omitempty"`
}

// ReplayManifest is the canonical replay record for one engagement.
type ReplayManifest struct {
	SchemaVersion int    `json:"schema_version"`
	EngagementID  string `json:"engagement_id"`

	// PolicyHash is hex SHA-256 of the *signed* policy YAML the
	// engagement was opened against. Distinct policies produce
	// distinct hashes; a tampered policy fails to load on replay.
	PolicyHash string `json:"policy_hash"`

	// AuditChainHead is the ThisHMAC of the last entry in the
	// audit chain at the time the manifest was built. Pinning the
	// head makes the manifest a snapshot — verification recomputes
	// the head and compares.
	AuditChainHead string `json:"audit_chain_head"`

	// EarliestEntry / LatestEntry are timestamps of the first and
	// last entries in the chain, for human-readable framing.
	EarliestEntry time.Time `json:"earliest_entry"`
	LatestEntry   time.Time `json:"latest_entry"`

	// EntryCount is the number of audit entries in the chain at
	// build time. A manifest's verification fails if the chain has
	// grown since the manifest was built (the engagement was
	// reopened — verify the original snapshot, then build a new
	// manifest for the continuation).
	EntryCount uint64 `json:"entry_count"`

	// ToolInvocations are the ordered tool runs recorded in the
	// chain, lowest-sequence first.
	ToolInvocations []ToolInvocation `json:"tool_invocations"`

	// Findings are pointers to findings registered against the
	// invocations above.
	Findings []FindingRef `json:"findings"`

	// BuiltAt is when this manifest was emitted (informational —
	// not covered by any HMAC; the chain head is the trust anchor).
	BuiltAt time.Time `json:"built_at"`
}

// BuildOptions configures Build.
type BuildOptions struct {
	// EngagementID restricts the build to this engagement; required.
	EngagementID string

	// PolicyHash is the hex SHA-256 of the signed policy YAML; the
	// caller computes this against the on-disk policy and passes it
	// in. Build does not re-read the policy.
	PolicyHash string

	// Source supplies the chain entries. The simplest source is
	// audit.Verify(...).Entries — but Verify doesn't return entries
	// today, so callers can also supply EntriesFromChain (below).
	Entries []audit.Entry
}

// Build assembles a ReplayManifest from an ordered slice of audit
// entries. The caller is responsible for verifying chain integrity
// FIRST (audit.Verify must return Valid=true) and then handing the
// raw entries here. Build does no integrity checks itself — it is
// strictly a structural lift of the chain into the manifest shape.
//
// Entries must be ordered by Sequence ascending. Build does not sort
// — it walks in input order and trusts the caller. (Audit chains
// are append-only with monotonically increasing Sequence, so the
// natural read order is correct.)
func Build(opts BuildOptions) (*ReplayManifest, error) {
	if opts.EngagementID == "" {
		return nil, errors.New("replay: EngagementID required")
	}
	if opts.PolicyHash == "" {
		return nil, errors.New("replay: PolicyHash required")
	}
	if len(opts.Entries) == 0 {
		return nil, errors.New("replay: no entries supplied")
	}

	m := &ReplayManifest{
		SchemaVersion: SchemaVersion,
		EngagementID:  opts.EngagementID,
		PolicyHash:    opts.PolicyHash,
		BuiltAt:       time.Now().UTC(),
	}

	for _, e := range opts.Entries {
		if e.EngagementID != "" && e.EngagementID != opts.EngagementID {
			return nil, fmt.Errorf("replay: entry %d engagement_id %q != manifest %q",
				e.Sequence, e.EngagementID, opts.EngagementID)
		}
		if m.EarliestEntry.IsZero() {
			m.EarliestEntry = e.Timestamp
		}
		m.LatestEntry = e.Timestamp
		m.EntryCount++
		m.AuditChainHead = e.ThisHMAC

		switch e.Kind {
		case audit.KindToolInvocation:
			ti, ok := toolInvocationFromEntry(e)
			if !ok {
				continue
			}
			m.ToolInvocations = append(m.ToolInvocations, ti)
		case audit.KindFindingRegistered:
			fr, ok := findingRefFromEntry(e)
			if !ok {
				continue
			}
			m.Findings = append(m.Findings, fr)
		}
	}

	// Stable order: by Sequence ascending. Already in order if
	// caller honored the contract; resort defensively.
	sort.SliceStable(m.ToolInvocations, func(i, j int) bool {
		return m.ToolInvocations[i].Sequence < m.ToolInvocations[j].Sequence
	})
	sort.SliceStable(m.Findings, func(i, j int) bool {
		return m.Findings[i].Sequence < m.Findings[j].Sequence
	})

	return m, nil
}

func toolInvocationFromEntry(e audit.Entry) (ToolInvocation, bool) {
	tool := getString(e.Detail, "tool")
	bundle := getString(e.Detail, "bundle_hash")
	invID := getString(e.Detail, "invocation_id")
	if tool == "" {
		return ToolInvocation{}, false
	}

	var args json.RawMessage
	if a, ok := e.Detail["args"]; ok {
		raw, err := json.Marshal(a)
		if err == nil {
			args = raw
		}
	}

	return ToolInvocation{
		Sequence:      e.Sequence,
		Timestamp:     e.Timestamp,
		Tool:          tool,
		InvocationID:  invID,
		CanonicalArgs: args,
		BundleHash:    bundle,
		EvidenceClass: getString(e.Detail, "evidence_class"),
	}, true
}

func findingRefFromEntry(e audit.Entry) (FindingRef, bool) {
	kind := getString(e.Detail, "kind")
	asset := getString(e.Detail, "asset")
	if kind == "" {
		return FindingRef{}, false
	}
	return FindingRef{
		Sequence:      e.Sequence,
		InvocationID:  getString(e.Detail, "invocation_id"),
		Kind:          kind,
		Asset:         asset,
		EvidenceClass: getString(e.Detail, "evidence_class"),
	}, true
}

func getString(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

// VerifyResult summarizes a manifest verification.
type VerifyResult struct {
	Valid    bool
	Mismatch string // populated on Valid=false
}

// Verify walks the engagement's audit chain (provided as entries)
// and confirms the manifest's tool-invocation list, finding refs,
// and chain head match the chain. The caller MUST first run
// audit.Verify against the underlying chain to confirm chain
// integrity — Verify here only confirms that the manifest
// faithfully represents the integrity-confirmed chain.
//
// Specifically Verify checks:
//
//   - manifest.AuditChainHead matches the last entry's ThisHMAC
//   - manifest.EntryCount equals len(entries)
//   - every (Sequence, BundleHash, Tool) tuple in
//     manifest.ToolInvocations has a matching audit entry
//   - every FindingRef in manifest.Findings has a matching
//     finding_registered audit entry
func Verify(m *ReplayManifest, entries []audit.Entry) VerifyResult {
	if m == nil {
		return VerifyResult{Mismatch: "nil manifest"}
	}
	if len(entries) == 0 {
		return VerifyResult{Mismatch: "no entries supplied"}
	}
	if uint64(len(entries)) != m.EntryCount {
		return VerifyResult{
			Mismatch: fmt.Sprintf("EntryCount=%d, chain has %d entries",
				m.EntryCount, len(entries)),
		}
	}
	last := entries[len(entries)-1]
	if last.ThisHMAC != m.AuditChainHead {
		return VerifyResult{
			Mismatch: fmt.Sprintf("AuditChainHead=%s, chain head=%s",
				m.AuditChainHead, last.ThisHMAC),
		}
	}

	bySeq := map[uint64]audit.Entry{}
	for _, e := range entries {
		bySeq[e.Sequence] = e
	}

	for _, ti := range m.ToolInvocations {
		e, ok := bySeq[ti.Sequence]
		if !ok {
			return VerifyResult{
				Mismatch: fmt.Sprintf("invocation seq=%d not in chain", ti.Sequence),
			}
		}
		if e.Kind != audit.KindToolInvocation {
			return VerifyResult{
				Mismatch: fmt.Sprintf("seq=%d kind=%s, expected tool_invocation",
					ti.Sequence, e.Kind),
			}
		}
		if got := getString(e.Detail, "tool"); got != ti.Tool {
			return VerifyResult{
				Mismatch: fmt.Sprintf("seq=%d tool=%q, manifest=%q",
					ti.Sequence, got, ti.Tool),
			}
		}
		if got := getString(e.Detail, "bundle_hash"); got != ti.BundleHash {
			return VerifyResult{
				Mismatch: fmt.Sprintf("seq=%d bundle_hash=%q, manifest=%q",
					ti.Sequence, got, ti.BundleHash),
			}
		}
	}

	for _, fr := range m.Findings {
		e, ok := bySeq[fr.Sequence]
		if !ok {
			return VerifyResult{
				Mismatch: fmt.Sprintf("finding seq=%d not in chain", fr.Sequence),
			}
		}
		if e.Kind != audit.KindFindingRegistered {
			return VerifyResult{
				Mismatch: fmt.Sprintf("finding seq=%d kind=%s, expected finding_registered",
					fr.Sequence, e.Kind),
			}
		}
	}

	return VerifyResult{Valid: true}
}
