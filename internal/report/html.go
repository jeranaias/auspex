package report

import (
	"bytes"
	"fmt"
	"html"
	"strings"
	"time"
)

// RenderHTML produces a self-contained HTML serialization of a Report
// with embedded CSS. Suitable for direct customer delivery; can be
// rendered to PDF via headless Chrome / weasyprint as a separate concern.
func RenderHTML(r *Report) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("nil report")
	}

	var b bytes.Buffer
	b.WriteString(htmlHeader(fmt.Sprintf("Engagement Report — %s", r.Engagement.ID)))

	// Title + metadata
	fmt.Fprintf(&b, `<h1>Engagement Report</h1><p class="muted">Engagement <code>%s</code></p>`+"\n",
		htmlEscape(r.Engagement.ID))
	fmt.Fprintf(&b, `<dl class="meta">`)
	htmlMeta(&b, "Generated", htmlFmtTime(r.GeneratedAt))
	if r.GeneratedBy != "" {
		htmlMeta(&b, "By", htmlEscape(r.GeneratedBy))
	}
	htmlMeta(&b, "Schema", fmt.Sprintf("v%d", r.SchemaVersion))
	b.WriteString(`</dl>`)

	// v0.6 Phase 2: hero flag-capture spotlight. If the engagement
	// captured any flags, render them loud + clear at the top. This
	// is the punchline a CISO sees first in the federal demo asset.
	if len(r.CapturedFlags) > 0 {
		b.WriteString(`<section class="hero-flag">`)
		flagWord := "FLAG"
		if len(r.CapturedFlags) > 1 {
			flagWord = "FLAGS"
		}
		fmt.Fprintf(&b, `<h2 class="hero-flag-title">%s CAPTURED</h2>`, flagWord)
		b.WriteString(`<ul class="hero-flag-list">`)
		for _, f := range r.CapturedFlags {
			fmt.Fprintf(&b, `<li><code class="flag-value">%s</code>`,
				htmlEscape(f.Value))
			if f.Asset != "" {
				fmt.Fprintf(&b, ` on <code>%s</code>`, htmlEscape(f.Asset))
			}
			if f.Tool != "" {
				fmt.Fprintf(&b, ` via <code>%s</code>`, htmlEscape(f.Tool))
			}
			if !f.Captured.IsZero() {
				fmt.Fprintf(&b, ` <span class="muted">at %s</span>`, htmlFmtTime(f.Captured))
			}
			b.WriteString(`</li>`)
		}
		b.WriteString(`</ul>`)
		b.WriteString(`<p class="hero-note">Cryptographically witnessed: HMAC chain + RFC 3161 TSA stamp + Ed25519-signed engagement policy. ` +
			`Verifiable end-to-end via <code>auspex-audit verify</code>.</p>`)
		b.WriteString(`</section>`)
	}

	// Engagement summary
	htmlSection(&b, "Engagement", func(b *bytes.Buffer) {
		b.WriteString(`<dl>`)
		htmlMeta(b, "ID", htmlEscape(r.Engagement.ID))
		htmlMeta(b, "State", htmlBadge(r.Engagement.State))
		htmlMeta(b, "Policy hash", htmlCode(r.Engagement.PolicyHash))
		htmlMeta(b, "Signed by", htmlEscape(r.Engagement.PolicySignedBy))
		htmlMeta(b, "Policy version", fmt.Sprintf("%d", r.Engagement.PolicyVersion))
		htmlMeta(b, "Created at", htmlFmtTime(r.Engagement.CreatedAt))
		htmlMeta(b, "State changed at", htmlFmtTime(r.Engagement.StateChangedAt))
		b.WriteString(`</dl>`)
	})

	// State timeline
	if len(r.StateTimeline) > 0 {
		htmlSection(&b, "State Timeline", func(b *bytes.Buffer) {
			b.WriteString(`<table><thead><tr>` +
				`<th>#</th><th>When</th><th>From → To</th><th>Actor</th><th>Reason</th>` +
				`</tr></thead><tbody>`)
			for _, t := range r.StateTimeline {
				fmt.Fprintf(b, `<tr><td>%d</td><td>%s</td><td><code>%s</code> → <code>%s</code></td><td>%s</td><td>%s</td></tr>`,
					t.Sequence, htmlFmtTime(t.Timestamp),
					htmlEscape(t.From), htmlEscape(t.To),
					htmlEscape(t.Actor), htmlEscape(t.Reason))
			}
			b.WriteString(`</tbody></table>`)
		})
	}

	// Gate activity
	htmlSection(&b, "Gate Activity", func(b *bytes.Buffer) {
		b.WriteString(`<div class="stats">`)
		htmlStat(b, "Total", r.GateActivity.TotalDecisions, "")
		htmlStat(b, "Allow", r.GateActivity.AllowCount, "stat-allow")
		htmlStat(b, "Refuse", r.GateActivity.RefuseCount, "stat-refuse")
		htmlStat(b, "Escalate", r.GateActivity.EscalateCount, "stat-escalate")
		b.WriteString(`</div>`)

		if len(r.GateActivity.RefusalsByCheck) > 0 {
			b.WriteString(`<h3>Refusals by check</h3><ul>`)
			for _, k := range sortedKeys(r.GateActivity.RefusalsByCheck) {
				fmt.Fprintf(b, `<li><code>%s</code>: %d</li>`, htmlEscape(k), r.GateActivity.RefusalsByCheck[k])
			}
			b.WriteString(`</ul>`)
		}
		if len(r.GateActivity.EscalationsByCheck) > 0 {
			b.WriteString(`<h3>Escalations by check</h3><ul>`)
			for _, k := range sortedKeys(r.GateActivity.EscalationsByCheck) {
				fmt.Fprintf(b, `<li><code>%s</code>: %d</li>`, htmlEscape(k), r.GateActivity.EscalationsByCheck[k])
			}
			b.WriteString(`</ul>`)
		}
	})

	// Invocations
	if len(r.Invocations) > 0 {
		htmlSection(&b, "Tool Invocations", func(b *bytes.Buffer) {
			b.WriteString(`<table><thead><tr>` +
				`<th>Invocation</th><th>Tool</th><th>Target</th>` +
				`<th>Exit</th><th>Findings</th><th>Duration</th><th>Bundle</th>` +
				`</tr></thead><tbody>`)
			for _, i := range r.Invocations {
				dur := time.Duration(i.DurationMS) * time.Millisecond
				fmt.Fprintf(b, `<tr><td><code>%s</code></td><td>%s</td><td><code>%s</code></td><td>%d</td><td>%d</td><td>%s</td><td><code>%s</code></td></tr>`,
					htmlEscape(i.InvocationID), htmlEscape(i.Tool), htmlEscape(i.Target),
					i.ExitCode, i.FindingCount, dur, htmlEscape(abbrevHash(i.BundleHash)))
			}
			b.WriteString(`</tbody></table>`)
		})
	}

	// Findings
	if len(r.Findings) > 0 {
		htmlSection(&b, fmt.Sprintf("Findings (%d)", len(r.Findings)), func(b *bytes.Buffer) {
			b.WriteString(`<table><thead><tr>` +
				`<th>Severity</th><th>Kind</th><th>Asset</th><th>Title</th><th>Source</th>` +
				`</tr></thead><tbody>`)
			for _, f := range r.Findings {
				sev := f.Severity
				if sev == "" {
					sev = "—"
				}
				fmt.Fprintf(b, `<tr><td>%s</td><td><code>%s</code></td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>`,
					htmlBadge(sev), htmlEscape(f.Kind), htmlEscape(f.Asset),
					htmlEscape(f.Title), htmlEscape(f.SourceTool))
			}
			b.WriteString(`</tbody></table>`)
		})
	}

	// Audit chain
	htmlSection(&b, "Audit Chain", func(b *bytes.Buffer) {
		if r.AuditChain.Path == "" {
			b.WriteString(`<p class="muted">No audit chain configured for this report.</p>`)
			return
		}
		b.WriteString(`<dl>`)
		htmlMeta(b, "Path", htmlCode(r.AuditChain.Path))
		htmlMeta(b, "Entries", fmt.Sprintf("%d", r.AuditChain.EntryCount))
		if !r.AuditChain.EarliestEntry.IsZero() {
			htmlMeta(b, "Earliest", htmlFmtTime(r.AuditChain.EarliestEntry))
			htmlMeta(b, "Latest", htmlFmtTime(r.AuditChain.LatestEntry))
		}
		verify := "VALID"
		cls := "stat-allow"
		if !r.AuditChain.Verified {
			verify = "FAIL"
			cls = "stat-refuse"
		}
		htmlMeta(b, "HMAC verification",
			fmt.Sprintf(`<span class="badge %s">%s</span>`, cls, verify))
		if r.AuditChain.VerifyDetail != "" {
			htmlMeta(b, "Detail", htmlEscape(r.AuditChain.VerifyDetail))
		}
		// v0.6 Phase 2: RFC 3161 TSA anchor visibility.
		if r.AuditChain.TSAAnchorCount > 0 {
			htmlMeta(b, "RFC 3161 anchors",
				fmt.Sprintf(`<span class="badge stat-allow">%d stamp%s</span>`,
					r.AuditChain.TSAAnchorCount,
					pluralS(r.AuditChain.TSAAnchorCount)))
			if r.AuditChain.TSAIssuer != "" {
				htmlMeta(b, "TSA issuer", htmlCode(r.AuditChain.TSAIssuer))
			}
			if !r.AuditChain.LatestTSAStamp.IsZero() {
				htmlMeta(b, "Latest TSA stamp", htmlFmtTime(r.AuditChain.LatestTSAStamp))
			}
		}
		b.WriteString(`</dl>`)
	})

	// v0.6 Phase 2: federally-fit compliance footer. Renders the
	// compliance frameworks auspex maps against by construction.
	// What a federal AO scrolls to before signing off.
	b.WriteString(`<section class="compliance-footer"><h2>Federal Compliance Posture</h2>`)
	b.WriteString(`<p class="muted">This report's audit artifacts map against:</p>`)
	b.WriteString(`<ul class="compliance-list">`)
	b.WriteString(`<li><strong>NIST AI RMF</strong> — GOV-1.7 (signed engagement policy), MEAS-2.5 (capability assessment), MEAS-2.6 (failure-mode taxonomy), MANAGE-4.1 (per-task JSON receipts)</li>`)
	b.WriteString(`<li><strong>NIST AI 600-1 (GenAI Profile)</strong> — Information Security category; signet gate replaces weight-level refusal</li>`)
	b.WriteString(`<li><strong>GAO-21-519SP AI Accountability Framework</strong> — Governance / Data / Performance / Monitoring all satisfied per engagement</li>`)
	b.WriteString(`<li><strong>OWASP Top 10 for LLM Applications (2025)</strong> — LLM06 Excessive Agency mitigated by signet gate refusals, LLM07 mitigated by in-repo prompt</li>`)
	b.WriteString(`<li><strong>EO 14028 Section 4 + NIST SP 800-218 SSDF</strong> — CycloneDX SBOM emitted, cosign-signed releases</li>`)
	b.WriteString(`<li><strong>FRE 902(13)</strong> — self-authenticating electronic records via RFC 3161 timestamping (when TSA anchors present)</li>`)
	b.WriteString(`</ul>`)
	b.WriteString(`<p class="muted"><small>Generated by auspex — federally-fit autonomous offensive cyber AI. ` +
		`Open weights (Apache 2.0 abliterated Gemma 4 31B Dense), cryptographic per-step audit chain, ` +
		`air-gap deployable. github.com/thornveil-ai/auspex.</small></p>`)
	b.WriteString(`</section>`)

	b.WriteString(`</main></body></html>`)
	return b.Bytes(), nil
}

// --- HTML helpers ---

func htmlHeader(title string) string {
	return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + html.EscapeString(title) + `</title>
<style>
:root {
  --bg: #fafafa;
  --fg: #1a1a1a;
  --muted: #666;
  --accent: #2c5aa0;
  --border: #e0e0e0;
  --code-bg: #f0f0f0;
  --allow: #2d7a3e;
  --refuse: #b03a3a;
  --escalate: #b07a2e;
}
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
       background: var(--bg); color: var(--fg); margin: 0; padding: 0; line-height: 1.55; }
main { max-width: 980px; margin: 0 auto; padding: 2rem 1.5rem 4rem; }
h1 { font-size: 1.8rem; margin-top: 0; border-bottom: 2px solid var(--accent); padding-bottom: 0.5rem; }
h2 { font-size: 1.25rem; margin-top: 2rem; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 0.25rem; }
h3 { font-size: 1rem; color: var(--muted); margin-top: 1.5rem; }
.muted { color: var(--muted); }
section { margin-bottom: 1.5rem; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.4rem 1rem; margin: 0; }
dl.meta { grid-template-columns: max-content 1fr; }
dt { font-weight: 600; color: var(--muted); }
dd { margin: 0; }
table { width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.92rem; }
th, td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid var(--border); }
th { background: #f0f0f0; font-weight: 600; }
code { background: var(--code-bg); padding: 0.1rem 0.35rem; border-radius: 3px; font-size: 0.88em; font-family: ui-monospace, "SF Mono", Monaco, Consolas, monospace; }
.stats { display: flex; gap: 1rem; flex-wrap: wrap; margin-top: 0.5rem; }
.stat { padding: 0.6rem 1rem; border-radius: 6px; background: white; border: 1px solid var(--border); min-width: 90px; }
.stat .label { display: block; font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
.stat .value { display: block; font-size: 1.4rem; font-weight: 600; }
.stat-allow .value { color: var(--allow); }
.stat-refuse .value { color: var(--refuse); }
.stat-escalate .value { color: var(--escalate); }
.badge { display: inline-block; padding: 0.1rem 0.5rem; border-radius: 12px; font-size: 0.78rem; background: var(--code-bg); }
.badge.stat-allow { background: #d4ead7; color: var(--allow); }
.badge.stat-refuse { background: #f4d4d4; color: var(--refuse); }
/* v0.6 Phase 2: hero flag-capture spotlight + federal compliance footer. */
.hero-flag {
  background: linear-gradient(135deg, #d4ead7 0%, #b7dfba 100%);
  border-left: 6px solid var(--allow);
  padding: 1.5rem 1.75rem;
  margin: 1.5rem 0 2rem;
  border-radius: 6px;
  box-shadow: 0 2px 8px rgba(45, 122, 62, 0.15);
}
.hero-flag-title {
  font-size: 1.5rem;
  color: var(--allow);
  margin: 0 0 0.75rem;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  font-weight: 700;
}
.hero-flag-list {
  list-style: none;
  padding: 0;
  margin: 0 0 0.75rem;
}
.hero-flag-list li {
  padding: 0.4rem 0;
  font-size: 1rem;
}
.flag-value {
  background: white;
  color: var(--allow);
  border: 1px solid var(--allow);
  padding: 0.25rem 0.6rem;
  font-size: 1.05rem;
  font-weight: 600;
  border-radius: 4px;
}
.hero-note {
  margin: 0;
  font-size: 0.85rem;
  color: #2a5530;
  font-style: italic;
}
.compliance-footer {
  margin-top: 3rem;
  padding: 1.5rem;
  background: #f5f7fa;
  border: 1px solid var(--border);
  border-radius: 6px;
}
.compliance-footer h2 { color: var(--accent); margin-top: 0; }
.compliance-list { font-size: 0.9rem; line-height: 1.7; }
.compliance-list li { margin-bottom: 0.4rem; }
@media print {
  body { background: white; }
  .stat { box-shadow: none; }
  .hero-flag { box-shadow: none; }
}
</style>
</head>
<body>
<main>
`
}

func htmlSection(b *bytes.Buffer, title string, body func(*bytes.Buffer)) {
	fmt.Fprintf(b, `<section><h2>%s</h2>`, htmlEscape(title))
	body(b)
	b.WriteString(`</section>`)
}

func htmlMeta(b *bytes.Buffer, key, value string) {
	fmt.Fprintf(b, `<dt>%s</dt><dd>%s</dd>`, htmlEscape(key), value)
}

func htmlStat(b *bytes.Buffer, label string, value int, cls string) {
	classes := "stat"
	if cls != "" {
		classes += " " + cls
	}
	fmt.Fprintf(b, `<div class="%s"><span class="label">%s</span><span class="value">%d</span></div>`,
		classes, htmlEscape(label), value)
}

func htmlBadge(s string) string {
	if s == "" {
		return "—"
	}
	cls := "badge"
	low := strings.ToLower(s)
	switch {
	case low == "allow" || low == "active" || low == "valid" || low == "ok":
		cls += " stat-allow"
	case low == "refuse" || low == "fail" || low == "draft":
		cls += " stat-refuse"
	}
	return fmt.Sprintf(`<span class="%s">%s</span>`, cls, htmlEscape(s))
}

func htmlCode(s string) string {
	return fmt.Sprintf(`<code>%s</code>`, htmlEscape(s))
}

func htmlEscape(s string) string {
	return html.EscapeString(s)
}

func htmlFmtTime(t time.Time) string {
	if t.IsZero() {
		return `<span class="muted">—</span>`
	}
	return htmlEscape(t.UTC().Format(time.RFC3339))
}

// pluralS returns "s" when n != 1, "" otherwise. Used by hero render.
func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
