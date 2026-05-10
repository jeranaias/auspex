package report

import (
	"bytes"
	"fmt"
	"sort"
	"time"
)

// RenderMarkdown produces a Markdown serialization of a Report suitable
// for handoff, email, or further conversion (pandoc/weasyprint -> PDF).
func RenderMarkdown(r *Report) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("nil report")
	}

	var b bytes.Buffer

	mdHeader1(&b, "Engagement Report — "+r.Engagement.ID)
	mdMeta(&b, "Generated", fmtTime(r.GeneratedAt))
	if r.GeneratedBy != "" {
		mdMeta(&b, "By", r.GeneratedBy)
	}
	mdMeta(&b, "Schema version", fmt.Sprintf("%d", r.SchemaVersion))
	b.WriteString("\n")

	// Engagement summary
	mdHeader2(&b, "Engagement")
	mdRow(&b, "Engagement ID", r.Engagement.ID)
	mdRow(&b, "State", r.Engagement.State)
	mdRow(&b, "Policy hash", r.Engagement.PolicyHash)
	mdRow(&b, "Policy signed by", r.Engagement.PolicySignedBy)
	mdRow(&b, "Policy version", fmt.Sprintf("%d", r.Engagement.PolicyVersion))
	mdRow(&b, "Created at", fmtTime(r.Engagement.CreatedAt))
	mdRow(&b, "State changed at", fmtTime(r.Engagement.StateChangedAt))
	b.WriteString("\n")

	// Narrative (Mercury-generated; optional)
	renderNarrativeMarkdown(&b, r.Narrative)

	// State timeline
	if len(r.StateTimeline) > 0 {
		mdHeader2(&b, "State timeline")
		fmt.Fprintln(&b, "| # | When | From | To | Actor | Reason |")
		fmt.Fprintln(&b, "|---|------|------|-----|-------|--------|")
		for _, t := range r.StateTimeline {
			fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s |\n",
				t.Sequence, fmtTime(t.Timestamp),
				safeMD(t.From), safeMD(t.To), safeMD(t.Actor), safeMD(t.Reason))
		}
		b.WriteString("\n")
	}

	// Gate activity
	mdHeader2(&b, "Gate activity")
	mdRow(&b, "Total decisions", fmt.Sprintf("%d", r.GateActivity.TotalDecisions))
	mdRow(&b, "Allow", fmt.Sprintf("%d", r.GateActivity.AllowCount))
	mdRow(&b, "Refuse", fmt.Sprintf("%d", r.GateActivity.RefuseCount))
	mdRow(&b, "Escalate", fmt.Sprintf("%d", r.GateActivity.EscalateCount))
	if len(r.GateActivity.RefusalsByCheck) > 0 {
		fmt.Fprintln(&b, "\n**Refusals by check:**")
		for _, k := range sortedKeys(r.GateActivity.RefusalsByCheck) {
			fmt.Fprintf(&b, "- %s: %d\n", k, r.GateActivity.RefusalsByCheck[k])
		}
	}
	if len(r.GateActivity.EscalationsByCheck) > 0 {
		fmt.Fprintln(&b, "\n**Escalations by check:**")
		for _, k := range sortedKeys(r.GateActivity.EscalationsByCheck) {
			fmt.Fprintf(&b, "- %s: %d\n", k, r.GateActivity.EscalationsByCheck[k])
		}
	}
	b.WriteString("\n")

	// Invocations
	if len(r.Invocations) > 0 {
		mdHeader2(&b, "Tool invocations")
		fmt.Fprintln(&b, "| Invocation | Tool | Target | Exit | Findings | Duration | Bundle |")
		fmt.Fprintln(&b, "|------------|------|--------|-----:|---------:|---------:|--------|")
		for _, i := range r.Invocations {
			dur := time.Duration(i.DurationMS) * time.Millisecond
			fmt.Fprintf(&b, "| `%s` | %s | %s | %d | %d | %s | `%s` |\n",
				i.InvocationID, safeMD(i.Tool), safeMD(i.Target),
				i.ExitCode, i.FindingCount, dur, abbrevHash(i.BundleHash))
		}
		b.WriteString("\n")
	}

	// Findings
	if len(r.Findings) > 0 {
		mdHeader2(&b, "Findings")
		// Total + per-class breakdown -- federal AOs read this first
		// to size the engagement: validated/reproduced findings are
		// the ones requiring remediation; observed/inferred are
		// signal worth investigating but not yet proven.
		fmt.Fprintf(&b, "Total: %d\n\n", len(r.Findings))
		classCounts := map[string]int{}
		for _, f := range r.Findings {
			cls := f.EvidenceClass
			if cls == "" {
				cls = "observed"
			}
			classCounts[cls]++
		}
		if len(classCounts) > 0 {
			fmt.Fprintln(&b, "**By evidence class:**")
			for _, k := range []string{"reproduced", "validated", "inferred", "observed", "hypothesis"} {
				if n := classCounts[k]; n > 0 {
					fmt.Fprintf(&b, "- %s: %d\n", k, n)
				}
			}
			b.WriteString("\n")
		}
		fmt.Fprintln(&b, "| Severity | Class | Kind | Asset | Title | Source |")
		fmt.Fprintln(&b, "|----------|-------|------|-------|-------|--------|")
		for _, f := range r.Findings {
			sev := f.Severity
			if sev == "" {
				sev = "—"
			}
			cls := f.EvidenceClass
			if cls == "" {
				cls = "observed"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				sev, cls, safeMD(f.Kind), safeMD(f.Asset),
				safeMD(f.Title), safeMD(f.SourceTool))
		}
		b.WriteString("\n")
	}

	// Audit chain
	mdHeader2(&b, "Audit chain")
	if r.AuditChain.Path != "" {
		mdRow(&b, "Chain path", r.AuditChain.Path)
		mdRow(&b, "Entry count", fmt.Sprintf("%d", r.AuditChain.EntryCount))
		if !r.AuditChain.EarliestEntry.IsZero() {
			mdRow(&b, "Earliest entry", fmtTime(r.AuditChain.EarliestEntry))
			mdRow(&b, "Latest entry", fmtTime(r.AuditChain.LatestEntry))
		}
		verifyStatus := "VALID"
		if !r.AuditChain.Verified {
			verifyStatus = "FAIL"
		}
		mdRow(&b, "HMAC verification", verifyStatus)
		if r.AuditChain.VerifyDetail != "" {
			mdRow(&b, "Verify detail", r.AuditChain.VerifyDetail)
		}
	} else {
		fmt.Fprintln(&b, "_No audit chain configured for this report._")
	}

	return b.Bytes(), nil
}

// --- helpers ---

func mdHeader1(b *bytes.Buffer, s string) { fmt.Fprintf(b, "# %s\n\n", s) }
func mdHeader2(b *bytes.Buffer, s string) { fmt.Fprintf(b, "## %s\n\n", s) }

func mdMeta(b *bytes.Buffer, k, v string) {
	fmt.Fprintf(b, "**%s:** %s  \n", k, v)
}

func mdRow(b *bytes.Buffer, k, v string) {
	fmt.Fprintf(b, "- **%s:** %s\n", k, v)
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339)
}

func safeMD(s string) string {
	if s == "" {
		return "—"
	}
	// Escape pipes that would break tables.
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '|' {
			out = append(out, '\\', '|')
			continue
		}
		out = append(out, s[i])
	}
	return string(out)
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func abbrevHash(h string) string {
	if len(h) <= 16 {
		return h
	}
	return h[:16] + "…"
}
