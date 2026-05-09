# 09 — Reporting & Evidence

> Federal customers buy the report. Capability without a defensible deliverable is a science project.

## What we deliver

Every engagement produces a structured **deliverable package**:

```
deliverable/
  executive_summary.pdf
  technical_findings.pdf
  evidence_bundle.zip
  attack_heatmap.html
  remediation_roadmap.pdf
  audit_chain.jsonl
  audit_chain.sig
  replay_package.tar.gz
  sarif/
    findings.sarif
    coverage.sarif
  customer_format/
    findings.yaml         # customer's preferred schema
  metadata/
    sow_hash.txt
    auth_letter_hash.txt
    engagement_signet_yaml.txt
    policy_versions/                 # every signed policy rev produced during engagement
      v1.signed.yaml
      v2.signed.yaml
      v3.signed.yaml
    amendment_timeline.yaml          # structured chronology of all amendments
    amendment_history.pdf            # human-readable amendment timeline for customer record
```

Every artifact is signed. The package as a whole has a Merkle root in the engagement audit chain.

## The executive summary

Auto-drafted by Scribe; human-edited before delivery. Length: 2–4 pages.

Structure:

1. **Engagement summary** (one paragraph, plain English, business-relevant)
2. **Risk posture** (qualitative + quantitative; aggregated CVSS×EPSS×KEV)
3. **Top 3–5 findings** (each: what, impact, recommended priority)
4. **Strategic recommendations** (architectural patterns observed across findings)
5. **Engagement metadata and scope evolution** (scope as committed at engagement start; ordered timeline of amendments with shape, reason, signing authority, and effective date; final scope at engagement close; methodology summary; audit chain reference). For engagements with no amendments, this collapses to a single-line "scope unchanged from engagement start" reference.

The exec summary is the only document a senior leader reads. Scribe drafts; the operator-in-charge edits; the operator's principal signs.

Auto-draft posture: Scribe produces a draft tagged "DRAFT — REQUIRES REVIEW" with explicit caveats about which sections are model-generated. We do not deliver model output to customers as-is.

## Technical findings

One per finding (high+ severity). Length: 1–4 pages each.

Per-finding structure:

```yaml
finding:
  id: fnd-2026-0517-acme-042
  title: "Authenticated SQL injection in /api/v2/reports endpoint"
  severity: critical
  cvss_v3: 9.8
  epss: 0.82
  kev_listed: false
  attack_techniques: [T1190, T1505.003]   # ATT&CK IDs
  
  affected_assets:
    - asset_id: asset-acme-app01
      url: https://app.acme.example/api/v2/reports
      
  description: |
    The `/api/v2/reports` endpoint accepts an authenticated POST with a
    `filter` parameter that is concatenated into a SQL query without
    parameterization. ...
    
  evidence:
    - bundle: evidence/inv-2026-0517-101422-burp-9e2d/
      summary: "Burp Suite payload demonstrating UNION-based SQLi extraction of database schema"
      hash: sha256:9e2d8f1a...
    - bundle: evidence/inv-2026-0517-102155-sqlmap-7f3a/
      summary: "sqlmap confirmation; --dbs successful enumeration"
      hash: sha256:7f3a4b2c...
  
  reproduction:
    prerequisites:
      - "Authenticated user with `reporting` role"
    steps:
      - "Authenticate as user with `reporting` role; obtain session cookie"
      - "POST to /api/v2/reports with body: {\"filter\": \"' UNION SELECT ...\"}"
      - "Observe schema disclosure in response"
    expected_result: "Database schema leaked in response body"
  
  impact:
    technical: |
      Full database read (and likely write, pending validation under HITL).
      Affects all customer data accessible to the application database.
    business: |
      Customer PII exposed; potential for data exfiltration or destruction.
      Compliance implications under SOC 2, GDPR, customer contracts.
  
  remediation:
    immediate:
      - "Disable /api/v2/reports endpoint until parameterized query implementation deployed"
    short_term:
      - "Refactor endpoint to use parameterized queries (prepared statements)"
      - "Add WAF rule blocking common SQL injection patterns at /api/v2/*"
    long_term:
      - "Static analysis integration in CI to catch unparameterized SQL"
      - "Code review checklist update"
    references:
      - "https://owasp.org/www-community/attacks/SQL_Injection"
      - "OWASP Cheat Sheet: SQL Injection Prevention"
  
  detection:
    indicators:
      - "POST requests to /api/v2/reports with `UNION` in filter parameter"
      - "Response sizes >5x normal for /api/v2/reports"
    sigma_rule: "rules/sql-injection-api-v2-reports.sigma.yaml"
    splunk_query: "..."
  
  audit_chain:
    first_seen: "audit_chain.jsonl#L4721"
    last_validated: "audit_chain.jsonl#L4892"
    policy_versions_in_effect:
      authored:   v2          # policy version active when finding first authored
      validated:  v3          # policy version active at last validation
      currently:  v3          # policy version active at engagement close
      asset_in_scope_at_close: true   # explicit; matters for findings against assets removed by contraction
```

Findings are templates with structured fields. Scribe fills the narrative portions; structured portions come directly from engagement state. Templates produce consistent, federally-acceptable output without LLM creativity in places where consistency matters.

## Evidence bundle

Per finding. Structure described in [01-ARCHITECTURE.md](01-ARCHITECTURE.md). Key properties:

- **Signed.** Detached signature per bundle and Merkle root for the package.
- **Replayable.** Every tool invocation captured with parameters, output, environment.
- **Sanitized.** Customer secrets / PII redacted via `RegexOutputCheck` (configurable per engagement).
- **Tamper-evident.** Cryptographic chain. Customer can verify any time.
- **Encrypted at rest** (Phase 1 PR 2.1, in flight). AES-GCM under a per-engagement key generated at engagement creation.

### Evidence-key lifecycle

Each engagement is provisioned a fresh 256-bit symmetric key at creation time. The key is generated by an `evidence.KeyRegistry` configured on the control plane (`auspex-control --evidence-key-dir <dir>`), persisted out-of-band, and referenced from the engagement record by an opaque `evidence_key_ref`.

Lifecycle:

| Phase | Action |
|---|---|
| Engagement create | Server calls `KeyRegistry.Generate(engagement_id)`; stores returned ref on the engagement record. |
| Wrapper invocation (PR 2.1) | `wrapper.WriteEvidence` resolves `evidence_key_ref` → key bytes → AES-GCM encrypts the bundle on the way to disk. Manifest records `enc_algo` and `nonce`; bundle hash covers ciphertext. |
| Report generation (PR 2.1) | `auspex-report` resolves the same ref to decrypt before emitting the customer-facing artifacts. |
| Engagement close | Key remains in the registry for retention-window verification. Rotation per amendment is a v1 concern. |

The reference is opaque to the engagement store: v0.x ships `DiskKeyRegistry` (refs are flat filenames under `KeyDir`); v1 will swap in a HSM/KMS resolver without changing call sites.

Encryption at rest is a federal requirement (NIST SP 800-53 SC-28). The `evidence_key_ref` lifecycle is what wires it; PR 2.1 plugs in the cipher.

## Attack heatmap

ATT&CK technique heatmap visualization. HTML + standalone JS, no external dependencies.

Per technique:

- Number of findings tagged with the technique
- Severity distribution
- Affected asset count
- Mitigation references (D3FEND)

Heatmap exports to MITRE ATT&CK Navigator JSON for blue-team consumption.

## Remediation roadmap

Findings prioritized as P0–P3:

| Priority | Definition |
|---|---|
| P0 | Critical CVSS, KEV-listed, validated exploit, low compensating controls |
| P1 | High CVSS, EPSS ≥ 0.5 OR KEV-listed, validated |
| P2 | Medium CVSS or low CVSS with thematic concentration |
| P3 | Hygiene findings, defense-in-depth recommendations |

Each priority bucket: list of findings, total estimated remediation effort, dependency graph (e.g., "P0 #1 fix unblocks P1 #4").

The roadmap addresses the *organizational* question — "where do we put our patching effort" — not just the technical one.

## Audit chain delivery

The full HMAC-chained audit log accompanies the deliverable. Customer-supplied (or customer-verified) HMAC key allows offline verification.

Verification:

```bash
$ signet verify --chain audit_chain.jsonl --key engagement.hmac.key
Audit chain verification:
  rows: 14,832
  earliest: 2026-05-17T08:00:01Z
  latest: 2026-05-29T17:42:11Z
  hmac_chain: VALID
  signature: VALID (signed by user-jmorgan@thornveil.ai)
  schema_version: 1
  
Status: VERIFIED
```

A failed verification means tampering — and indicates a serious problem the customer must escalate.

## Amendment timeline

For engagements with mid-engagement amendments, the deliverable includes a structured chronology so the customer's record matches the audit chain.

```yaml
# amendment_timeline.yaml
schema_version: 1
engagement_id: eng-2026-0517-acme

policy_versions:
  - version: v1
    effective_from: 2026-05-20T08:00:00-04:00
    effective_until: 2026-05-22T10:14:33Z
    source: engagement_start
    signed_by: user-jdoe
    signature_ref: policy_versions/v1.signed.yaml
  - version: v2
    effective_from: 2026-05-22T10:14:33Z
    effective_until: 2026-05-26T15:42:11Z
    source: amendment
    amendment_id: amd-001
  - version: v3
    effective_from: 2026-05-26T15:42:11Z
    effective_until: null              # current at engagement close
    source: amendment
    amendment_id: amd-002

amendments:
  - amendment_id: amd-001
    proposed_at: 2026-05-22T09:48:00Z
    proposed_by: user-jmorgan
    proposal_source: customer_initiated
    shape: expansion
    reason: "Customer subsidiary network now in scope per Acme letter dated 2026-05-22"
    proposed_changes:
      scope.in_scope.networks: { add: [198.52.0.0/24] }
    identity_verification:
      webauthn_verified: true
      oob_callback_verified: true
      callback_target: "+1-555-0100 (matches SOW)"
    path: fast        # within pre-authorized superset
    signed_by: user-msmith
    signed_at: 2026-05-22T10:11:18Z
    applied_at: 2026-05-22T10:14:33Z
    apply_duration_seconds: 195
    in_flight_drained: 0
    audit_chain_refs:
      proposed: "audit_chain.jsonl#L9214"
      signed:   "audit_chain.jsonl#L9216"
      applied:  "audit_chain.jsonl#L9218"
    sentinel_advisories:
      review:  none
      drift:   none
      cleanup: not_applicable

  - amendment_id: amd-002
    proposed_at: 2026-05-26T13:30:00Z
    proposed_by: user-jdoe
    proposal_source: customer_initiated
    shape: contraction
    reason: "Acme entering remediation freeze on prod-app-cluster; remove from scope"
    proposed_changes:
      scope.in_scope.networks: { remove: [203.0.113.16/28] }
    identity_verification:
      webauthn_verified: true
      oob_callback_verified: true
    path: fast
    cleanup_phase:
      started_at: 2026-05-26T13:35:14Z
      verified_at: 2026-05-26T15:38:42Z
      duration_seconds: 7408
      implants_retired: 2
      credentials_flushed: 4
      persistence_cleared: 0
      verification_record: "audit_chain.jsonl#L11203..L11247"
    signed_by: user-jdoe
    signed_at: 2026-05-26T15:40:08Z
    applied_at: 2026-05-26T15:42:11Z
    apply_duration_seconds: 123
    in_flight_drained: 1
    sentinel_advisories:
      review: "AmendmentReviewAdvisory: cleanup of 2 implants required before contraction; surfaced to AO at proposal time"
      cleanup: "CleanupVerificationAdvisory: passed at 2026-05-26T15:38:42Z"

scope_diff_summary:
  initial_scope_at_start:
    networks: [198.51.100.0/24, 203.0.113.0/28]
  final_scope_at_close:
    networks: [198.51.100.0/24, 203.0.113.0/15, 198.52.0.0/24]   # 203.0.113.16/28 removed
  net_change:
    added: [198.52.0.0/24]
    removed: [203.0.113.16/28]

findings_affected_by_amendments:
  - finding_id: fnd-2026-0517-acme-018
    asset: 203.0.113.20
    affected_by: amd-002
    impact: "Asset removed from scope after finding authored; finding retained per on_retroactive_contraction policy (retain_with_flag); flagged in customer report"
```

The companion `amendment_history.pdf` is a 2–4 page human-readable narrative covering the same content with operator commentary on operational implications.

**Why this is in the deliverable.** Federal customers' records must reconcile with our audit chain. The amendment timeline is the bridge — every scope change, every signature, every cleanup phase, every Sentinel advisory, every affected finding. Auditing the engagement from the customer side six months later is a deterministic walk of this file plus the audit chain.

## Replay package

Sanitized, parameter-only command log enabling reproduction without raw output. Allows customer's blue team to:

- Re-run scans to validate fixes
- Add detections (Sigma rules, Splunk queries) tested against the replay
- Train staff on the engagement's attack chain

Replay is sanitized: credentials redacted (handles only), engagement-scope-only commands. Replay execution requires the customer's own credentials and authorization.

## SARIF export

Findings exported in SARIF 2.1.0 for tool-chain integration:

- DAST/SAST tool aggregators
- Compliance dashboards
- Vulnerability management platforms (DefectDojo, etc.)

SARIF is the de-facto interchange format for security findings. Federal customers' SecDevOps teams expect it.

## Customer-format export

Some customers have their own finding schema. Auspex supports per-customer export schemas:

```yaml
# customer-acme-format.yaml
schema_version: 1
field_mapping:
  finding_id: id
  title: title
  severity:
    transform: severity_to_acme_levels
    table: { critical: P1, high: P2, medium: P3, low: P4, info: P5 }
  cvss: cvss_v3
  ...
```

Adapter generates the customer-format YAML/JSON from canonical finding records.

## Federal report format

DoD/IC customers often require specific report formats:

- DoD Vulnerability Disclosure Program format (where applicable)
- CISA Binding Operational Directive reporting format
- Service-specific formats (Army CYBERSECTYP, Navy CIRT, etc.)

Templates in `templates/federal/`. Generation is template-driven — not LLM-driven for federal-format compliance.

## Operator UI for report editing

The web console includes a finding editor:

- Live preview of rendered finding
- Side-by-side: model draft / human edit / final
- Per-finding sign-off workflow (operator → senior operator → engagement lead)
- Customer-facing redaction layer (separate audit)

No finding ships to customer until the engagement lead's sign-off receipt is in the audit chain.

## What we will NOT do in reports

- **No model output verbatim to customer.** All sections that contain model output have explicit operator sign-off.
- **No findings without evidence bundles.** A finding without evidence is a hypothesis, not a finding. Hypotheses go in a separate "things to validate next time" section.
- **No CVSS scores without justification.** Every CVSS score has the vector string and a one-sentence justification.
- **No "AI-discovered" branding.** The customer is paying for an engagement, not a tech demo. Whether AI or human discovered a finding is operationally relevant only when it bears on confidence.
- **No leaderboard claims.** "Found N issues in M hours" is irrelevant to the customer's decision.

## Quality assurance pipeline

Pre-delivery checks:

1. **Schema validation.** All findings have required fields.
2. **Cross-reference validation.** Every CVE reference resolves; every ATT&CK ID is valid.
3. **Evidence completeness.** Every finding has at least one evidence bundle.
4. **PII redaction sweep.** RegexOutputCheck pass on all rendered narrative.
5. **Audit chain integrity.** Full chain verifies before delivery package assembled.
6. **Sign-off receipts.** All required sign-offs present.
7. **Customer-format roundtrip.** Customer-format export re-parsed, validated against canonical.
8. **Amendment timeline integrity.** For engagements with amendments: every policy version referenced in any finding's `policy_versions_in_effect` exists in the `policy_versions/` directory; every amendment in `amendment_timeline.yaml` has corresponding audit chain rows; scope diff in the timeline matches `engagement.signet.yaml` v1 vs final.
9. **Findings-against-now-OOS-assets flagging.** Every finding whose asset was removed from scope by a contraction is flagged in the customer-facing report per `on_retroactive_contraction` policy.

Failure of any check halts delivery. Operator triages.

## Delivery and post-delivery

Delivery via customer-specified channel: SFTP to customer's environment, S3 with customer-controlled key, physical media for air-gapped customers.

Post-delivery:

- 30-day Q&A window included in engagement (operator answers customer questions about findings)
- Remediation validation engagements priced separately
- Findings retired from active state after customer confirms remediation
- Audit chain retained per engagement contract terms (typically 1–7 years)

## Open questions

- **AI-disclosure language.** Customers increasingly ask "was AI involved in this finding?" Recommendation: per-finding boolean + transparency statement up front. Don't hide.
- **Evidence retention burden.** Long retention is expensive. Recommendation: tiered storage (hot ≤ 90 days, cold ≥ 90 days, archive ≥ 1 year) with audit chain hash anchoring at each tier transition.
- **Federal report format library.** Build out vs partner. Recommendation: build the top 5 (DoD CYBERSECTYP, JFHQ-DODIN, USCYBERCOM, DOE CIRC, CISA) and partner for niche formats.
