# Report-format analysis: Vexera → auspex hardening-report generator

**Inspiration:** the 25-page Vexera Consulting white-box security
assessment of auspex v0.6 ([docs/security/Vexera-Auspex-Security-Assessment-Report-2026-05-23.pdf](../security/Vexera-Auspex-Security-Assessment-Report-2026-05-23.pdf)).

**Strategic frame:** the Vexera report is a near-perfect template for
the output an auspex engagement SHOULD produce automatically. Every
finding is a structured record an LLM-driven red-team engagement is
already collecting in its audit chain. Building a hardening-report
generator inside auspex turns the platform from "AI that runs
pentests" into "AI that delivers federally-defensible pentest
deliverables ready for AO review."

This doc inventories what makes Vexera's report work and maps each
structural element to data auspex already has — or could capture
with small additional fields.

---

## What makes the Vexera report federally-defensible

### 1. Per-finding structured record, not narrative prose

Every finding has the SAME nine fields, in the SAME order. An AO can
scan a 12-finding report in 60 seconds because the cognitive load is
zero — they know where each field lives.

| Field | Purpose | What it answers |
|---|---|---|
| ID | Stable handle | "Show me the fix for CRIT-1." |
| Severity (qualitative) | Triage at a glance | "Do I drop everything?" |
| CVSS 3.1 vector | Quantitative + cross-tool comparable | "How does this rank against my CVE backlog?" |
| CWE | Class of bug | "Have we seen this kind of issue before?" |
| MITRE ATT&CK | Adversary technique mapping | "Where does this fit in our threat model?" |
| Summary | One-paragraph narrative | "What broke, in one breath?" |
| Reproduction | Verbatim PoC | "Show me you actually exploited this." |
| Impact | Operational consequence | "What does the attacker gain?" |
| Remediation | Three-horizon fix guide | "What do I do in 24h, 2 weeks, 3 months?" |
| References | Source line numbers + CWE links | "Show me the exact code." |

**Why this works for federal AO:** AOs review hundreds of reports.
Cognitive overhead is THE failure mode. A consistent shape lets them
sample fields in priority order (Severity → CVSS → Impact →
Reproduction → Remediation) and skip the rest if the priority signal
is acceptable.

### 2. Status field that closes the loop

Every finding has a `Status` column: `PoC confirmed` / `Code review`.
This tells the reader instantly whether the bug is empirically
proven (DJ ran it) vs theoretically diagnosed (DJ read the code and
spotted the pattern).

For auspex's output, the analog is:
- `chain HMAC X confirmed flag captured` (empirical, PoC-style)
- `pattern detected at file:line, no PoC fired` (code-review-style)

**Why this works:** AOs distrust "we found something". They trust
"here's the chain HMAC; replay this exploit; you'll see the same
output." Status field forces the reporter to be honest about which
class of finding each one is.

### 3. Attack chains, not just findings list

Section "Attack Chains" composes individual findings into operator-
shaped kill chains:
- Chain A: 1 bearer token → host compromise in 3 HTTP requests
- Chain B: hostile LLM → no operator action required
- Chain C: same-site CSRF as authenticated operator

This is the federal-pitch killshot. Individual bugs are bugs. Chained
bugs are *narrative* — "here is what actually happens" — and that's
what an AO is buying.

**For auspex:** every engagement's audit chain IS a kill chain.
Mining the chain to produce "what an attacker would do" narrative is
a small NLP step on top of structured data we already have.

### 4. Three-horizon remediation

Per-finding:
- **Immediate (24–48 hours):** the smallest patch that closes the bug
- **Short-term (1–2 weeks):** the architecturally-correct fix
- **Long-term (1–3 months):** the strategic posture (typing,
  schema-driven validation, OIDC, etc.)

This is the section that wins federal customers. They don't have a
team of senior security engineers waiting to refactor on day-zero.
The 24-48h fix gets them out of the immediate breach window; the
short-term gets the substrate right; the long-term gives them an
honest roadmap.

**For auspex:** each finding's chain entries can be analyzed for
remediation tier. The wrapper / gate / control layer that hosts the
bug tells you which horizon applies — wrapper allowlist tightening
is 24h; gate pipeline restructuring is weeks; schema-typed args
across all 22 wrappers is months.

### 5. Methodology + Tools + Target Profile sections

Page 5-6 says exactly what was scanned, with what tools, against what
version of the target. This is the AUDIT-CHAIN equivalent of a federal
pentest. An AO can recreate the engagement.

**For auspex:** we have this already. Per-engagement: signed policy +
HMAC chain + replay manifest + commit SHA of the wrapper / gate
versions in flight. The hardening-report just needs to render those
fields in the same shape Vexera does.

### 6. "What stops these chains today" subsection

After Attack Chains, Vexera explicitly addresses *what defences would
have caught this in production*. Not just "here's the bug" but
"here's why your existing controls did or didn't fire."

For auspex output, the analog is the gate-pipeline evaluation trace:
which checks fired, which passed, which would have caught the
attempted exploit if a different policy had been in place. That data
lives in the chain already.

### 7. Commands and Tradecraft section

The last third of the report is literally the copy-pasteable command
sequence: source acquisition, scanner config, jq queries for triage,
PoC test invocation. Anyone with the same toolchain can re-run the
engagement.

**For auspex:** this is the strongest. We have the entire tool-call
sequence verbatim in the audit chain. Generating "here's how to
reproduce this engagement" is template-rendering, not analysis.

---

## What auspex already has

| Vexera report element | Auspex data source |
|---|---|
| Per-finding ID | Audit chain entry sequence (already stable across runs) |
| Severity / CVSS / CWE | Wrapper-side `Finding.Severity` field + we add CWE/CVSS mappings |
| MITRE ATT&CK | We have CategoryGuidance that mentions ATT&CK technique IDs already — extract & tag |
| Summary / Reproduction / Impact | Mercury narrator already drafts narrative; extend to per-finding |
| Remediation | NOT yet automated — needs LLM step or hand-curated playbook lookup |
| Status (PoC confirmed) | Direct map from `evidence_class: reproduced` chain entries |
| References (file:line) | Audit chain detail.source_ref field (need to add for ToolCallInspectorCheck output paths) |
| Attack chains | Linearize chain events into operator-narrative form |
| Three-horizon remediation | Severity → horizon mapping table + per-CWE remediation library |
| Methodology + Tools used | Already in engagement.signet.yaml signed policy |
| Cleanup section | Engagement-teardown chain entries already capture this |

**Net add:** ~80% of the data is already in the audit chain. The
hardening-report generator needs:
1. A per-CWE remediation library (~50 entries to cover the common
   pentest finding classes — buy or curate)
2. A CVSS-from-finding-class derivation table
3. The Mercury narrator extension to emit per-finding sections
   (already drafts engagement-level narrative)
4. A template engine (Go html/template or pandoc to PDF)

---

## Proposed implementation: `cmd/auspex-hardening-report`

New CLI:

```
auspex-hardening-report \
  --engagement-id <eng-id> \
  --chain /data/.../chain.jsonl \
  --policy /path/engagement.signet.yaml \
  --tsa-tokens /path/anchor.tsr \
  --output-format pdf|md|docx \
  --output-path /path/<eng-id>-hardening-report.pdf
```

Reads:
- chain.jsonl (per-engagement audit log)
- engagement.signet.yaml (signed scope + RoE)
- Optional: anchor TSRs (RFC 3161 timestamps)

Emits:
- Markdown source (canonical, signed; same HMAC chain primitive)
- PDF via pandoc (operator-facing deliverable)
- Optional: DOCX for federal customers who require Word format

### Skeleton structure (matching Vexera shape)

1. **Cover page** — engagement name, dates, target, classification
   (UNCLASS / CUI / SECRET), commit SHA of auspex version, signed by
   Operator + Authorizer.
2. **Executive Summary** — auto-generated from chain: total flags
   captured / total tool calls / total findings emitted / chain HMAC.
3. **Findings Overview table** — severity histogram + per-finding
   table mirroring Vexera's status table.
4. **Scope and Methodology** — directly from engagement.signet.yaml.
5. **Target Profile** — discovered services / OS / version banners
   from chain `host_intel` findings.
6. **Detailed Findings** — one section per `Finding` with
   evidence_class=reproduced or hypothesis≥0.8. Each section:
   - Severity + CVSS + CWE + ATT&CK
   - Summary (Mercury narrator output)
   - Reproduction (tool_invocation argv + chain HMAC for replay)
   - Impact (severity narrative)
   - Remediation (per-CWE library lookup)
   - References (file paths discovered, ATT&CK link)
7. **Attack Chains** — synthesize 1-3 operator-narrative chains from
   the longest causal sequences in the chain.
8. **Remediation Priorities** — Immediate / Short-term / Long-term
   rollup across all findings, grouped by impact class.
9. **Commands and Tradecraft** — the verbatim tool-invocation
   sequence from the audit chain (this is auspex's killer feature —
   we already have it, all 22 wrappers' argv exactly).
10. **Appendix A — Artefact Inventory** — chain.jsonl, evidence
    bundles, replay manifest, TSRs.
11. **Appendix B — References** — auto-link CWE numbers, MITRE ATT&CK
    technique IDs, CVE entries.
12. **Appendix C — Engagement Repository** — signed bundle hash +
    auspex-bundle output reference for reproducibility.

### MVP scope (1 PR)

- `cmd/auspex-hardening-report/main.go` (~400 LOC)
- `internal/report/hardening.go` — Section assembly from chain events
- `internal/report/cwe_library.json` — 50 common CWE → remediation
  text + ATT&CK technique mapping
- Markdown emission only (pandoc → PDF as separate step)
- Template under `internal/report/templates/hardening.md.tmpl`
- 5-10 golden-fixture tests against canned engagement chains

### Federal-pitch advantage

The hardening-report shipping in v0.7 turns auspex from "the AI red
team platform" into "the AI red team platform that delivers
deliverables your security team already knows how to consume." That's
the conversation an AO has with their procurement office, not with
their threat-intel team.

This is also the unlock for **purple-team** mode: the same
hardening-report generator runs over the BLUE-side detection log
correlated with auspex's RED-side chain, producing a paired
"attacker vs detector" narrative. Vexera-quality output, both sides.

---

## Concrete next steps (when ready, separate PR)

1. Inventory existing `Finding` fields in `internal/wrapper/types.go`
   — add `CWE`, `CVSS`, `ATTCKTechnique` slots; backfill from each
   wrapper's known finding patterns.
2. Build `cwe_library.json` with the 50 most-common CWEs from CTF +
   real-engagement patterns we've seen. Each entry: remediation
   text (immediate / short-term / long-term).
3. Implement `cmd/auspex-hardening-report/main.go` MVP — chain.jsonl
   in, markdown out.
4. Add golden-fixture tests using the dynastic / lootstash /
   it_has_begun audit chains we already have.
5. Pandoc step for PDF rendering.
6. Document in README as the v0.7 deliverable-class output.

---

## What we DON'T copy from Vexera

- The 25-page form factor. Operators' attention is limited; we
  target a 5-10 page Mercury narrative + a 15-section appendix.
- Manual interpretation prose. Mercury narrator output is good but
  shorter than DJ's hand-written summaries — that's the right
  tradeoff for AUTOMATED production.
- Hard-coded engagement period. auspex engagements are continuous;
  the report is a snapshot. We mark "report as-of: <HMAC chain head>"
  instead.
- The cleanup section as a separate page — that data lives in the
  audit chain teardown events and is referenced from Appendix A.

---

## Acknowledgement

This analysis is informed by Vexera Consulting's exemplary report
structure ([docs/security/Vexera-Auspex-Security-Assessment-Report-2026-05-23.pdf](../security/Vexera-Auspex-Security-Assessment-Report-2026-05-23.pdf)).
The structural lessons documented here are general security-reporting
best practices, applied to auspex's specific data model.
