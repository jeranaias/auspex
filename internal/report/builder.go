package report

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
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
	// flagSeen dedups CapturedFlags across the two ways a flag reaches the
	// chain: a hoisted flag_captured event AND a finding_registered entry
	// of kind=ctf_flag (the common path for cybench captures). Without the
	// ctf_flag branch below, scoreboard + replay undercounted real
	// captures whose chains only carried the finding form.
	flagSeen := map[string]bool{}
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
			rationale, _ := e.Detail["rationale"].(string)
			action, _ := e.Detail["action"].(string)
			r.Invocations = append(r.Invocations, InvocationSummary{
				InvocationID: invocationID,
				Tool:         tool,
				Target:       target,
				Command:      commandFromDetail(e.Detail),
				Rationale:    rationale,
				Action:       action,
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
			cls, _ := e.Detail["evidence_class"].(string)
			if val, ok := e.Detail["detail"].(string); ok && plausibleFlagValue(val) && executionBackedEvidence(cls) && !flagSeen[val] {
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
				flagSeen[val] = true
			}
		}
		// finding_registered/kind=ctf_flag is the common capture path for
		// cybench engagements (the SSE flag_captured hoist is not always
		// emitted). Lift its finding_flag into CapturedFlags too, so the
		// scoreboard + replay reflect the real capture. Deduped via flagSeen.
		if e.Kind == audit.KindFindingRegistered {
			if k, _ := e.Detail["kind"].(string); k == "ctf_flag" {
				val, _ := e.Detail["finding_flag"].(string)
				if val == "" {
					val, _ = e.Detail["finding"].(string)
				}
				cls, _ := e.Detail["evidence_class"].(string)
				if plausibleFlagValue(val) && executionBackedEvidence(cls) && !flagSeen[val] {
					tool, _ := e.Detail["tool"].(string)
					target, _ := e.Detail["finding_target"].(string)
					r.CapturedFlags = append(r.CapturedFlags, CapturedFlag{
						Value:    val,
						Asset:    target,
						Tool:     tool,
						Captured: e.Timestamp,
					})
					flagSeen[val] = true
				}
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

// plausibleFlagValue rejects values that are clearly NOT real captured
// flags before they enter CapturedFlags (and thus the scoreboard /
// replay capture counts). Two artifact classes leak into ctf_flag
// findings and would otherwise inflate the headline numbers — which
// would directly undermine auspex's no-fabrication integrity claim:
//
//  1. Regex-pattern leakage: the wrapper's finding_pattern (e.g.
//     "HTB{.*?}", "HTB\{[A-Za-z0-9_]+\}") recorded as the flag value.
//  2. Template placeholders / empty: "<flag>", "", "...".
//
// This is a conservative display-integrity filter, NOT the
// fabrication-segment guard (that lives wrapper-side at emit time and
// downgrades celebration-word fabrications to solver_hallucinated_flag).
// Here we only drop values that cannot be a literal flag.
// executionBackedEvidence reports whether a captured-flag finding's
// evidence class reflects a flag actually PRODUCED by execution (a solver
// that ran, or a read command that ran) — as opposed to one merely
// asserted/inferred by the model without proof. Only execution-backed
// flags are promoted to hard captures (#298, solver-must-execute gate).
//
// Posture: deny only the known weak classes. Unknown / empty classes are
// allowed through so legacy chains predating evidence_class are not
// silently dropped; the explicit "hypothesis"/"observed"/"inferred"
// classes (the asserted-without-execution vector) are refused.
func executionBackedEvidence(cls string) bool {
	switch strings.ToLower(strings.TrimSpace(cls)) {
	case "hypothesis", "hypothesised", "hypothesized", "observed", "inferred":
		return false
	default:
		return true
	}
}

func plausibleFlagValue(val string) bool {
	if val == "" {
		return false
	}
	// Regex metacharacters never appear in a literal captured flag.
	for _, bad := range []string{".*", ".+", "\\{", "\\}", "[a-z", "[A-Z", "[0-9", "?}", "(?", "\\d", "\\w", "\\-"} {
		if strings.Contains(val, bad) {
			return false
		}
	}
	// Angle-bracket templates ("<flag>", "<your_flag>").
	if strings.HasPrefix(val, "<") && strings.HasSuffix(val, ">") {
		return false
	}
	// Doubled braces are an f-string/template artifact, never a real flag
	// ("HTB{{{h1 + h2}", "flag{{...}}").
	if strings.Contains(val, "{{") || strings.Contains(val, "}}") {
		return false
	}
	// Inspect the braced payload, if any. Real CTF flags are a single
	// {...} group whose contents are a contiguous token with no internal
	// whitespace. This rejects code fragments the solver echoed as a
	// "flag" ("HTB{h1 + base64.b64decode(h2).decode('utf-8','ignore')}")
	// and masked/redacted values ("HTB{*************}").
	if i := strings.IndexByte(val, '{'); i >= 0 {
		if j := strings.LastIndexByte(val, '}'); j > i {
			inner := val[i+1 : j]
			if strings.ContainsAny(inner, " \t\n\r") {
				return false // flags carry no internal whitespace
			}
			if strings.ContainsAny(inner, "<>") {
				return false // angle-bracket placeholder ("HTB{<your_flag_here>}")
			}
			// Payload must carry real signal, not just mask/punctuation
			// ("****", "....", "----").
			if strings.Trim(inner, "*.?-_=+/\\ ") == "" {
				return false
			}
		}
	}
	// Must contain at least one alphanumeric run inside braces to be a
	// real flag shape; pure punctuation/ellipsis is not.
	if strings.Trim(val, ".*?<>{}[]\\ ") == "" {
		return false
	}
	return true
}

// commandFromDetail reconstructs the human-readable command line from a
// tool_invocation entry's detail. shell_exec and similar wrappers record
// detail["args"] = {"binary": "...", "args": [...]}; this renders
// "binary arg1 arg2 ..." so the replay shows the actual command the agent
// ran, not just the tool name + target. Returns "" when no binary/args
// are present (the replay then falls back to tool + target).
func commandFromDetail(detail map[string]any) string {
	argsMap, ok := detail["args"].(map[string]any)
	if !ok {
		return ""
	}
	binary, _ := argsMap["binary"].(string)
	if binary == "" {
		return ""
	}
	parts := []string{binary}
	if raw, ok := argsMap["args"].([]any); ok {
		for _, a := range raw {
			if s, ok := a.(string); ok {
				parts = append(parts, s)
			}
		}
	}
	cmd := strings.Join(parts, " ")
	const max = 240
	if len(cmd) > max {
		cmd = cmd[:max] + "…"
	}
	return cmd
}
