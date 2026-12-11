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

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/engagement"
	"github.com/thornveil-ai/auspex/internal/evidence"
	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// BuildOptions configures a report build.
type BuildOptions struct {
	// Store is the engagement persistence (required).
	Store *engagement.SQLiteStore

	// AuditRegistry resolves the per-engagement audit chain (preferred).
	// When set, Build verifies and reads the chain via the registry,
	// which keeps HMAC keys inside the audit package.
	AuditRegistry audit.Registry

	// AuditChainPath / AuditChainKey are a legacy fallback for callers
	// that don't yet hold a Registry. Ignored when AuditRegistry is set.
	AuditChainPath string
	AuditChainKey  []byte

	// EvidenceRoot is the parent directory for per-engagement evidence bundles (optional).
	EvidenceRoot string

	// EvidenceKeys (optional) decrypts AES-GCM-encrypted bundles when
	// the engagement was created with a per-engagement evidence key.
	// When nil, encrypted bundles are detected (manifest.EncAlgo set)
	// but findings cannot be read; the manifest summary still loads.
	EvidenceKeys evidence.KeyRegistry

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
	if opts.AuditRegistry != nil {
		if err := loadAuditViaRegistry(opts.AuditRegistry, engagementID, r); err != nil {
			return nil, fmt.Errorf("load audit: %w", err)
		}
	} else if opts.AuditChainPath != "" {
		if err := loadAudit(opts.AuditChainPath, opts.AuditChainKey, engagementID, r); err != nil {
			return nil, fmt.Errorf("load audit: %w", err)
		}
	}

	// Evidence: enrich invocation summaries with manifest data
	if opts.EvidenceRoot != "" {
		if err := loadEvidence(opts.EvidenceRoot, engagementID, eng.EvidenceKeyRef, opts.EvidenceKeys, r); err != nil {
			return nil, fmt.Errorf("load evidence: %w", err)
		}
	}

	return r, nil
}

// loadAuditViaRegistry resolves the engagement's chain through the
// registry, verifies it, then streams entries into the report.
func loadAuditViaRegistry(reg audit.Registry, engagementID string, r *Report) error {
	res, err := reg.Verify(engagementID)
	if err != nil {
		// Verify-failure-as-error is normal in two cases: chain doesn't
		// exist yet (engagement just created), or registry is misconfigured.
		// Either way we record the detail and return success so the report
		// still renders.
		r.AuditChain.VerifyDetail = err.Error()
		return nil
	}
	path, err := reg.ChainPath(engagementID)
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
	return streamAuditFile(path, engagementID, r)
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

	return streamAuditFile(path, engagementID, r)
}

// streamAuditFile reads a chain JSONL file, filters entries to
// engagementID, and populates the report's gate activity, state
// timeline, and invocation summary fields. In per-engagement mode the
// filter is a defense-in-depth no-op (every entry is for this id); in
// shared mode the filter is load-bearing.
func streamAuditFile(path, engagementID string, r *Report) error {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		if os.IsNotExist(err) {
			// Chain not yet created — engagement has produced no entries.
			return nil
		}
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
		// v0.6 Phase 2 Federal Edition: RFC 3161 anchor surfacing.
		// Track tsa_anchor entries separately so the report can
		// communicate court-admissibility (FRE 902(13)) to a federal AO.
		if e.Kind == audit.KindTSAAnchor {
			r.AuditChain.TSAAnchorCount++
			r.AuditChain.LatestTSAStamp = e.Timestamp
			if issuer, ok := e.Detail["tsa_issuer"].(string); ok {
				r.AuditChain.TSAIssuer = issuer
			}
		}
		// v0.6 Phase 2: hero capture-flag detection. SSE chain emits a
		// flag_captured event with detail["detail"] = the literal flag
		// (e.g. "HTB{...}"). The findings table catches kind=ctf_flag
		// separately; this branch lifts the flag into the hero render.
		if e.Kind == "flag_captured" {
			if val, ok := e.Detail["detail"].(string); ok && val != "" {
				tool, _ := e.Detail["tool"].(string)
				target, _ := e.Detail["target"].(string)
				step, _ := e.Detail["step_id"].(string)
				r.CapturedFlags = append(r.CapturedFlags, CapturedFlag{
					Value:    val,
					Asset:    target,
					Tool:     tool,
					StepID:   step,
					Captured: e.Timestamp,
				})
			}
		}
	}
	return sc.Err()
}

// readBundleFile reads name from invocation directory invDir, decrypting
// it under key when the manifest indicates the bundle is encrypted.
// Returns (nil, nil) when the file is absent (in-progress invocation,
// missing optional file) so callers can degrade gracefully. Returns an
// error only on integrity failure (decrypt failed, key wrong) — these
// are not soft failures.
func readBundleFile(invDir, name string, m *wrapper.Manifest, key []byte) ([]byte, error) {
	path := invDir + "/" + name
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if m.EncAlgo == "" {
		return data, nil
	}
	if key == nil {
		// Encrypted bundle but no key supplied; the report can still
		// render the audit-derived view, so degrade silently.
		return nil, nil
	}
	plain, err := evidence.Decrypt(data, key)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", name, err)
	}
	return plain, nil
}

// loadEvidence enriches invocation summaries by reading per-invocation
// manifest.yaml files from the evidence root, and aggregates findings.
//
// When the engagement has an evidence key reference (evidenceKeyRef !=
// "") and a key registry is configured (keys != nil), encrypted bundle
// files are decrypted before parsing. The manifest itself is never
// encrypted (it carries the per-file nonces and plain hashes that make
// the bundle interpretable), so the manifest read path is identical
// whether the bundle is encrypted or not.
func loadEvidence(evidenceRoot, engagementID, evidenceKeyRef string, keys evidence.KeyRegistry, r *Report) error {
	engDir := evidenceRoot + "/" + engagementID
	entries, err := os.ReadDir(engDir)
	if err != nil {
		// No evidence dir is fine for engagements that haven't run anything.
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	// Resolve the engagement's key once if needed.
	var engKey []byte
	if evidenceKeyRef != "" && keys != nil {
		k, err := keys.Resolve(evidenceKeyRef)
		if err != nil {
			return fmt.Errorf("resolve evidence key %s: %w", evidenceKeyRef, err)
		}
		engKey = k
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

		// findings.yaml is the structured wrapper output. Read +
		// (optionally) decrypt it under the engagement's evidence key.
		findingsBytes, err := readBundleFile(
			engDir+"/"+ent.Name(), "findings.yaml", &m, engKey)
		if err != nil || findingsBytes == nil {
			continue
		}
		var findings []wrapper.Finding
		if err := yaml.Unmarshal(findingsBytes, &findings); err != nil {
			continue
		}
		for _, f := range findings {
			cls := string(f.EvidenceClass)
			if cls == "" {
				cls = string(wrapper.EvidenceObserved) // conservative default
			}
			r.Findings = append(r.Findings, FindingSummary{
				Kind:          f.Kind,
				Asset:         f.Asset,
				Severity:      f.Severity,
				Title:         f.Title,
				Description:   f.Description,
				SourceTool:    m.Tool,
				InvocationID:  m.InvocationID,
				Detail:        f.Detail,
				EvidenceClass: cls,
			})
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
