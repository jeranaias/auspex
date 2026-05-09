package report

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeranaias/auspex/internal/audit"
	"github.com/jeranaias/auspex/internal/engagement"
	"github.com/jeranaias/auspex/internal/wrapper"
)

// BuildOptions configures a report build.
type BuildOptions struct {
	// Store is the engagement persistence (required).
	Store *engagement.SQLiteStore

	// AuditChainPath is the JSONL audit chain (optional).
	AuditChainPath string

	// AuditChainKey is the HMAC key for audit chain verification (required if AuditChainPath set).
	AuditChainKey []byte

	// EvidenceRoot is the parent directory for per-engagement evidence bundles (optional).
	EvidenceRoot string

	// GeneratedBy identifies the operator running the report build.
	GeneratedBy string
}

// Build assembles a Report for a given engagement ID by reading from
// the engagement store, walking the audit chain (if configured), and
// loading evidence manifests for each tool invocation.
//
// Each source is independent — the report degrades gracefully when
// audit chain or evidence is unavailable (a planning report on a
// draft engagement, say, won't have audit entries yet).
func Build(ctx context.Context, engagementID string, opts BuildOptions) (*Report, error) {
	if opts.Store == nil {
		return nil, fmt.Errorf("Store required")
	}

	eng, err := opts.Store.Get(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("get engagement: %w", err)
	}

	r := &Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   time.Now().UTC().Truncate(time.Second),
		GeneratedBy:   opts.GeneratedBy,
		Engagement: EngagementSummary{
			ID:             eng.ID,
			State:          string(eng.State),
			PolicyHash:     eng.PolicyHash,
			PolicySignedBy: eng.PolicySignedBy,
			PolicyVersion:  eng.PolicyVersion,
			CreatedAt:      eng.CreatedAt,
			StateChangedAt: eng.StateChangedAt,
		},
		GateActivity: GateActivitySummary{
			RefusalsByCheck:    map[string]int{},
			EscalationsByCheck: map[string]int{},
		},
	}

	// Audit chain: state transitions, gate activity, invocation links
	if opts.AuditChainPath != "" {
		if err := loadAudit(opts.AuditChainPath, opts.AuditChainKey, engagementID, r); err != nil {
			return nil, fmt.Errorf("load audit: %w", err)
		}
	}

	// Evidence: enrich invocation summaries with manifest data
	if opts.EvidenceRoot != "" {
		if err := loadEvidence(opts.EvidenceRoot, engagementID, r); err != nil {
			return nil, fmt.Errorf("load evidence: %w", err)
		}
	}

	return r, nil
}

// loadAudit walks the audit chain (filtered to this engagement) and
// populates Report fields.
func loadAudit(path string, key []byte, engagementID string, r *Report) error {
	// First, verify the chain.
	if len(key) > 0 {
		res, err := audit.Verify(path, key)
		if err != nil {
			r.AuditChain.VerifyDetail = err.Error()
			return nil
		}
		r.AuditChain.Path = path
		r.AuditChain.EntryCount = res.EntryCount
		r.AuditChain.EarliestEntry = res.EarliestEntry
		r.AuditChain.LatestEntry = res.LatestEntry
		r.AuditChain.Verified = res.Valid
		if !res.Valid && res.FirstFailure != nil {
			r.AuditChain.VerifyDetail = fmt.Sprintf(
				"first failure at sequence %d: %v (%s)",
				res.FirstFailure.Sequence, res.FirstFailure.Reason, res.FirstFailure.Detail)
			return nil
		}
	}

	// Stream entries, filter by engagement, populate sections.
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e audit.Entry
		if err := json.Unmarshal(line, &e); err != nil {
			continue
		}
		if e.EngagementID != engagementID {
			continue
		}

		switch e.Kind {
		case audit.KindStateTransition:
			from, _ := e.Detail["from"].(string)
			to, _ := e.Detail["to"].(string)
			actor, _ := e.Detail["actor"].(string)
			reason, _ := e.Detail["reason"].(string)
			r.StateTimeline = append(r.StateTimeline, StateTransition{
				Sequence:  e.Sequence,
				From:      from,
				To:        to,
				Actor:     actor,
				Reason:    reason,
				Timestamp: e.Timestamp,
			})
		case audit.KindCheckResult:
			r.GateActivity.TotalDecisions++
			switch e.Outcome {
			case audit.OutcomeAllow:
				r.GateActivity.AllowCount++
			case audit.OutcomeRefuse:
				r.GateActivity.RefuseCount++
				r.GateActivity.RefusalsByCheck[e.Check]++
			case audit.OutcomeEscalate:
				r.GateActivity.EscalateCount++
				r.GateActivity.EscalationsByCheck[e.Check]++
			}
		case audit.KindToolInvocation:
			tool, _ := e.Detail["tool"].(string)
			target, _ := e.Detail["target"].(string)
			invocationID, _ := e.Detail["invocation_id"].(string)
			bundleHash, _ := e.Detail["bundle_hash"].(string)
			evidenceDir, _ := e.Detail["evidence_dir"].(string)
			exitCode := 0
			if v, ok := e.Detail["exit_code"]; ok {
				switch n := v.(type) {
				case int:
					exitCode = n
				case float64:
					exitCode = int(n)
				}
			}
			findingCount := 0
			if v, ok := e.Detail["finding_count"]; ok {
				switch n := v.(type) {
				case int:
					findingCount = n
				case float64:
					findingCount = int(n)
				}
			}
			r.Invocations = append(r.Invocations, InvocationSummary{
				InvocationID: invocationID,
				Tool:         tool,
				Target:       target,
				ExitCode:     exitCode,
				FindingCount: findingCount,
				BundleHash:   bundleHash,
				EvidenceDir:  evidenceDir,
				StartedAt:    e.Timestamp,
			})
		}
	}
	return sc.Err()
}

// loadEvidence enriches invocation summaries by reading per-invocation
// manifest.yaml files from the evidence root, and aggregates findings.
func loadEvidence(evidenceRoot, engagementID string, r *Report) error {
	engDir := evidenceRoot + "/" + engagementID
	entries, err := os.ReadDir(engDir)
	if err != nil {
		// No evidence dir is fine for engagements that haven't run anything.
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	manifestByID := map[string]wrapper.Manifest{}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		manifestPath := engDir + "/" + ent.Name() + "/manifest.yaml"
		data, err := os.ReadFile(manifestPath) //nolint:gosec
		if err != nil {
			continue // not fatal; some invocation directories may be in progress
		}
		var m wrapper.Manifest
		if err := yaml.Unmarshal(data, &m); err != nil {
			continue
		}
		manifestByID[m.InvocationID] = m

		// Also load findings.yaml for this invocation
		findingsPath := engDir + "/" + ent.Name() + "/findings.yaml"
		if findingsData, err := os.ReadFile(findingsPath); err == nil { //nolint:gosec
			var findings []wrapper.Finding
			if err := yaml.Unmarshal(findingsData, &findings); err == nil {
				for _, f := range findings {
					r.Findings = append(r.Findings, FindingSummary{
						Kind:         f.Kind,
						Asset:        f.Asset,
						Severity:     f.Severity,
						Title:        f.Title,
						Description:  f.Description,
						SourceTool:   m.Tool,
						InvocationID: m.InvocationID,
						Detail:       f.Detail,
					})
				}
			}
		}
	}

	// Enrich already-known invocations from audit; add missing ones from evidence
	knownIDs := map[string]int{}
	for i, inv := range r.Invocations {
		knownIDs[inv.InvocationID] = i
		if m, ok := manifestByID[inv.InvocationID]; ok {
			r.Invocations[i].StartedAt = m.StartedAt
			r.Invocations[i].CompletedAt = m.CompletedAt
			r.Invocations[i].DurationMS = m.DurationMS
		}
	}
	for id, m := range manifestByID {
		if _, known := knownIDs[id]; known {
			continue
		}
		r.Invocations = append(r.Invocations, InvocationSummary{
			InvocationID: m.InvocationID,
			Tool:         m.Tool,
			Target:       m.Target,
			ExitCode:     m.ExitCode,
			FindingCount: m.FindingCount,
			BundleHash:   m.BundleHash,
			StartedAt:    m.StartedAt,
			CompletedAt:  m.CompletedAt,
			DurationMS:   m.DurationMS,
		})
	}

	// Sort invocations chronologically
	sort.Slice(r.Invocations, func(i, j int) bool {
		return r.Invocations[i].StartedAt.Before(r.Invocations[j].StartedAt)
	})
	return nil
}
