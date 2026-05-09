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
		b.WriteString(`</dl>`)
	})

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
@media print {
  body { background: white; }
  .stat { box-shadow: none; }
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
