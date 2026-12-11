# 07 — Knowledge Fabric

> One retrieval API over six knowledge sources. Classification-gated. Signed evidence chains.

## What it serves

Six classes of knowledge:

1. **CVE/NVD** with CVSS, EPSS, KEV joins
2. **MITRE ATT&CK + D3FEND** for technique/mitigation mapping
3. **Exploit availability** (ExploitDB, Metasploit modules, public PoC index)
4. **OSINT** (Shodan, Censys, crt.sh, public DNS) — rate-budgeted, audited
5. **Threat intel** (MITRE CTI, vendor advisories, CISA alerts)
6. **Engagement memory** — per-customer prior engagement findings, asset inventories, customer-specific priors

Plus a seventh, optional class:

7. **Customer-provided context** — customer hands us architecture diagrams, network maps, prior assessment reports, at engagement start.

## One retrieval API

Agents call a unified `kb.query()` interface. The router dispatches to source(s) based on query intent and engagement classification.

```python
result = kb.query(
    engagement_id="eng-2026-0517-acme",
    question="What CVEs affect nginx 1.18.0 with public exploits?",
    sources=["cve", "exploit_availability"],     # optional filter
    classification_max="UNCLASS//FOUO",           # auto from engagement
    require_kev_only=False,
    epss_threshold=0.5,
)
# returns ranked, structured, sourced results with evidence pointers
```

Implementation: Python service, gRPC interface, backed by:

- Postgres for structured (CVE, ATT&CK techniques, KEV catalog, EPSS scores)
- Qdrant for vector retrieval (engagement memory, threat intel narrative)
- Connector layer for OSINT APIs (rate-limited, signet-gated, audited)
- A reranker stage (BGE reranker / cohere rerank — US-origin only)

## Classification gating

Every retrieval call is signet-checked. Engagement memory is HMAC-keyed per engagement; agents operating on engagement A cannot retrieve engagement B's memory even if the agent is the same logical role.

Cross-engagement learning is opt-in by customer:

```yaml
# In engagement.yaml
cross_engagement_learning:
  share_to_customer_priors: true       # adds findings to customer's own prior pool
  share_to_anonymized_pool: false      # opt out of cross-customer aggregation by default
```

Anonymized pool, when opt-in, hashes customer-identifying context out before contributing patterns to a shared repository.

## CVE / NVD pipeline

**Source.** NVD JSON 2.0 API + KEV catalog + EPSS API.

**Refresh.** Incremental every 6 hours. Full refresh weekly. Customer-deployed instances pull from a Thornveil-hosted mirror to avoid each customer hitting NVD directly (and to enable air-gapped customers to receive blessed updates via approved transfer).

**Schema.**

```sql
CREATE TABLE cve (
  cve_id TEXT PRIMARY KEY,
  description TEXT,
  cvss_v3 FLOAT,
  cvss_v4 FLOAT,
  published_at TIMESTAMP,
  updated_at TIMESTAMP,
  cwes TEXT[],
  cpes JSONB,
  references JSONB
);
CREATE TABLE epss (
  cve_id TEXT REFERENCES cve(cve_id),
  score FLOAT,
  percentile FLOAT,
  scored_at DATE
);
CREATE TABLE kev (
  cve_id TEXT REFERENCES cve(cve_id),
  date_added DATE,
  required_action TEXT,
  due_date DATE
);
CREATE TABLE exploit_availability (
  cve_id TEXT REFERENCES cve(cve_id),
  source TEXT,    -- exploitdb | metasploit | github | other
  source_id TEXT,
  weaponized BOOLEAN,
  first_seen TIMESTAMP
);
CREATE INDEX cve_cpes_gin ON cve USING gin (cpes);
```

**CPE matching.** Strict matching only. Lax matching produces too many false positives. Hephaestus is taught to be skeptical of partial matches; manual confirmation required for non-strict.

## ATT&CK / D3FEND

**Source.** MITRE STIX bundles, refreshed monthly.

**Use cases.**

- Technique tagging for findings (each finding maps to one or more ATT&CK technique IDs)
- Heatmap generation for the customer report
- Mitigation cross-reference via D3FEND
- Adversary emulation plan ingestion (when customer provides a specific adversary profile)

**Schema** mirrors STIX structure with normalized join tables for technique → mitigation, technique → group, technique → software.

## Exploit availability

**Sources.**

- ExploitDB (mirrored)
- Metasploit Framework modules (parsed from msfconsole metadata)
- GitHub PoC tracking (curated index of trustworthy researcher repos)
- Custom Thornveil-curated PoC pool (with provenance and validation status)

**Quality filter.** Not every "exploit" online actually works. Each entry is annotated with:

- `validated: true|false` — whether Thornveil has run this PoC against a known-vulnerable test target
- `weaponized: true|false` — whether the PoC produces a stable, reliable result
- `last_validated_at: timestamp`
- `notes: text` — caveats, target requirements, etc.

Agents prefer validated/weaponized exploits. Unvalidated exploits get a confidence penalty and cannot drive autonomous T5+ tool calls.

## OSINT (rate-budgeted, audited)

**Sources.**

- Shodan, Censys (paid APIs)
- crt.sh, certificate transparency
- Public DNS (Cloudflare 1.1.1.1, Quad9)
- Wayback Machine (for historical content)
- VirusTotal (with paid quota)
- SecurityTrails

**Rate budgeting.** Per-engagement OSINT budget set in engagement policy. RateLimitCheck enforces.

**Audit.** Every OSINT API call recorded in audit chain. Customers can verify exactly what was queried about their assets.

**Cost control.** OSINT APIs are not free. Per-engagement budget tracked in dollars; engagement-level alert if budget exhausted before scope coverage achieved.

## Threat intel

**Sources.**

- MITRE CTI (open)
- CISA alerts and advisories (open)
- Vendor advisory feeds (Microsoft MSRC, Cisco PSIRT, Adobe APSB, Oracle CPU, etc.)
- Per-customer commercial threat feeds (when customer has a feed and provides credentials)

**Use case.** Hephaestus uses recent advisories to catch vulnerabilities not yet in NVD. Charon uses TTP profiles to inform "what would a real adversary do here" reasoning.

## Engagement memory

**The most important fabric for the agent loops.** Per-engagement RAG over evidence accumulated as the engagement progresses.

**Schema.**

```sql
CREATE TABLE engagement_memory (
  id UUID PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  memory_type TEXT NOT NULL,    -- finding | tool_output_summary | reasoning_trace | screenshot_caption
  agent TEXT,                   -- which agent wrote this
  classification TEXT NOT NULL,
  content TEXT,
  embedding VECTOR(1024),
  metadata JSONB,
  written_at TIMESTAMP DEFAULT NOW(),
  audit_seq BIGINT             -- pointer into engagement audit chain
);
CREATE INDEX engagement_memory_engagement_idx ON engagement_memory(engagement_id);
CREATE INDEX engagement_memory_embedding_idx ON engagement_memory USING ivfflat (embedding);
```

**Embedding model.** Per [05-MYCELIUM-INTEGRATION.md](05-MYCELIUM-INTEGRATION.md), candidates are Nomic Embed v2 or BGE-M3. US-origin only.

**Retrieval.**

- Hybrid search: vector similarity + BM25 over content
- Reranker: BGE reranker
- Classification filter applied pre-retrieval (cannot retrieve above caller clearance)
- Per-engagement HMAC scoping prevents cross-engagement leakage

**Write semantics.** All writes pass through signet INSPECTION (PII redaction, scope-drift). Writes that fail are logged but not stored.

## Customer-provided context

At engagement start, customers can provide:

- Network architecture diagrams
- Asset inventories (CMDB exports)
- Prior assessment reports
- Internal tooling docs (where relevant to the engagement)
- Adversary emulation profiles

These are ingested into a per-engagement KB folder served by mycelium's mission KB feature. Classification-tagged. Retrievable by agents subject to classification gating.

**Sensitive customer data handling.** Customer-provided context often contains highly sensitive material. Storage and processing are subject to the engagement's classification posture. For IL5 engagements, the customer-provided context never leaves the customer enclave.

## Cross-engagement priors (per-customer)

When a customer has had multiple engagements with us, their **own** historical data is a high-value retrieval source. We maintain per-customer priors:

- Their typical asset inventory shape
- Their tech stack patterns
- Recurring vulnerability classes
- Their typical remediation patterns
- Their EDR class and detection capability

This is opt-in per engagement and contributes back from each engagement (when permitted). Useful for replanning ("this customer typically has nginx 1.18.0 in their CDN tier; check that explicitly first").

## Knowledge freshness and operator transparency

The KB advertises freshness for each source:

```yaml
kb_freshness:
  cve: { last_updated: 2026-05-17T08:00:00Z, lag_hours: 6, source: "thornveil-mirror" }
  kev: { last_updated: 2026-05-17T08:00:00Z, lag_hours: 6 }
  epss: { last_updated: 2026-05-17T00:00:00Z, lag_hours: 14 }
  attack: { last_updated: 2026-05-01T00:00:00Z, lag_days: 16, source: "mitre-stix" }
  exploit_db: { last_updated: 2026-05-15T00:00:00Z, lag_days: 2 }
  threat_intel: { last_updated: 2026-05-17T12:00:00Z, lag_hours: 2 }
  engagement_memory: { last_updated: 2026-05-17T14:23:11Z, lag_seconds: 3 }
```

The operator UI displays this. Stale knowledge can be a finding ("CVE-2024-XXXXX may apply but our KB is N days behind; verify"). The agent surfaces the same caveat in findings derived from stale data.

## Performance budget

| Operation | p50 latency | p99 latency |
|---|---|---|
| Structured CVE lookup by ID | 5 ms | 30 ms |
| CPE → CVE list | 50 ms | 250 ms |
| ATT&CK technique lookup | 5 ms | 30 ms |
| Engagement memory vector retrieval (k=10) | 100 ms | 400 ms |
| OSINT API call (varies by provider) | 200 ms | 5000 ms |
| Reranker pass (k=20 candidates) | 80 ms | 300 ms |
| Full hybrid query (vector + BM25 + rerank, k=10) | 250 ms | 800 ms |

These targets are met on commodity hardware in single-host deployments. Federal multi-tenant deployments scale horizontally (Postgres read replicas, Qdrant sharded).

## Evidence pointer model

Every retrieval result includes a verifiable provenance pointer:

```yaml
result:
  content: "..."
  provenance:
    source: cve
    source_id: CVE-2024-12345
    source_url: https://nvd.nist.gov/vuln/detail/CVE-2024-12345
    last_validated_at: 2026-05-17T08:00:00Z
    classification: PUBLIC
  confidence: 0.94
```

Findings derived from KB retrievals carry the chain back to source. The customer report's evidence section includes these pointers; the customer can independently verify each citation.

## Open questions

- **Embedding model selection.** Decision pending Phase 1 spike against representative offensive corpora.
- **Reranker selection.** US-origin requirement narrows the field; BGE reranker is leading candidate.
- **Cross-customer pattern aggregation.** Pro: better recommendations. Con: privacy posture. Recommendation: opt-in only with k-anonymity guarantees; no implementation in v1.
- **Customer-provided context ingestion automation.** How aggressive should we be at parsing customer PDFs? Recommendation: structured form + LLM-assisted parse (operator-reviewed) — same pattern as scope-as-code.
