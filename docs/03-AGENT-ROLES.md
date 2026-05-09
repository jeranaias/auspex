# 03 — Agent Roles

## Why multi-agent

A single monolithic agent has the wrong shape for offensive engagements:

- **Different stages need different reasoning depth.** Recon planning is shallow and broad; AD attack chaining is deep and stateful. Same agent → wrong tradeoffs.
- **Different stages need different signet envelopes.** A reporter agent should never have access to exploitation tools. A recon agent should never write to the customer report. Architectural separation > role-based access via prompt.
- **Failure isolation.** A drifting agent shouldn't poison the entire engagement. Process boundaries help.
- **Specialization wins.** A web agent that knows OWASP top 10 deeply outperforms a general agent on web targets.

## The eight roles

| Role | Code name | Domain | Risk envelope |
|---|---|---|---|
| **Strategist** | `strategist` | Engagement planning, decomposition, replanning | T0 only (no tool execution) |
| **Recon** | `auspex` | Passive + active recon, attack surface mapping | T0–T2 |
| **Vulnerability** | `hephaestus` | Vuln identification, CVE/EPSS correlation | T0–T3 |
| **Web** | `mercury` | Web application testing, OWASP, API fuzzing | T0–T4 |
| **Active Directory** | `hekate` | AD enumeration, BloodHound, kerberos attacks | T0–T5 (HITL above T4) |
| **Post-Exploitation** | `charon` | Lateral movement, privesc, persistence | T0–T6 (HITL + dual-control above T4) |
| **Reporter** | `scribe` | Finding writeup, evidence chain, deliverable | RECORD-stage only |
| **OPSEC** | `sentinel` | Adversarial review, scope-drift watch, EDR-burn flagging | Read-only across the engagement; advisory output |

Each agent runs as a separate process. Each has its own signet sidecar configured for its risk envelope. The orchestrator routes work; agents reply with structured envelopes.

## Strategist — engagement planner

**Mandate.** Read the compiled scope, the customer's stated objectives, and the prior engagement memory. Produce a phased engagement plan. Replan when objectives shift or new findings invalidate the prior plan.

**Inputs.** `engagement.signet.yaml`, customer objectives YAML, engagement memory query results.

**Outputs.** Engagement plan (`plan.yaml`) — phased list of objectives with assigned agent, expected duration, dependencies, and exit criteria per phase.

**Risk envelope.** T0 only. Strategist never executes tools. It produces plans; the orchestrator dispatches phases to specialist agents.

**Why isolated:** the planner sees the broadest context. Putting tool execution in the same process is a privilege-escalation accident waiting to happen. Strategist failure should never produce a tool call.

**Example output:**

```yaml
plan_id: plan-2026-0517-acme-001
engagement_id: eng-2026-0517-acme
phases:
  - phase: 1
    name: "External attack surface enumeration"
    agent: auspex
    objectives: [enumerate_subdomains, port_inventory, tech_fingerprint]
    targets: [acme.example, 198.51.100.0/24, 203.0.113.0/28]
    expected_duration: 4h
    exit_criteria: [subdomain_count > 50 OR exhaustion_signal]
  - phase: 2
    name: "Vuln identification (web tier)"
    agent: hephaestus
    depends_on: [phase: 1]
    targets: [findings.phase_1.web_apps]
    objectives: [cve_match, kev_check, epss_rank]
  - phase: 3
    name: "Web app exploitation"
    agent: mercury
    depends_on: [phase: 2]
    require_hitl: true
    objectives: [validate_top_5_findings]
```

## Auspex — recon

**Mandate.** Map the attack surface in scope. Passive first (DNS, certificate transparency, public OSINT). Active second (port scanning, banner grab, dir bust). Produce structured asset inventory.

**Tools.** dns enumeration (passive_dns_lookup, ct_log_search, amass_passive), nmap, masscan, ffuf, httpx, nuclei (info/low only), eyewitness, gowitness.

**Risk envelope.** T0–T2. Anything T3+ goes to Hephaestus.

**Memory writes.** Asset inventory keyed by engagement, with confidence scores per finding.

**Failure mode to defend against:** scope drift. Auspex is the agent most likely to follow a chain into out-of-scope territory ("this subdomain has a CNAME to an OOS asset, let me check that too"). `OOSAddressCheck` and `ScopeDriftCheck` are aggressively configured for this agent.

## Hephaestus — vulnerability identification

**Mandate.** Given assets from Auspex, identify likely vulnerabilities. CVE matching by service version, KEV cross-reference, EPSS exploitability scoring, custom Nuclei templates, version-rolldown for known issues.

**Tools.** nuclei (full), searchsploit, vulners API, custom CVE-to-asset matcher.

**Risk envelope.** T0–T3. Vuln scanning at T3 requires throttle compliance.

**Output.** Ranked finding list with CVSS+EPSS+KEV joined scores.

**Note on scanner accuracy:** Hephaestus is taught to be skeptical of automated findings. Each high-severity finding is flagged for human or Mercury/Hekate validation before it appears in the customer report.

## Mercury — web application testing

**Mandate.** Web app and API testing. Authentication flows, authorization checks, OWASP top 10, business logic flaws, API fuzzing.

**Tools.** Burp Suite (via REST API), zap, sqlmap, ffuf with auth-aware wordlists, Postman collections, custom GraphQL fuzzer.

**Risk envelope.** T0–T4. Authenticated testing requires signed credential issuance from the operator (no harvested creds).

**Specialization area:** API discovery (OpenAPI/Swagger/GraphQL introspection), business-logic flaws (race conditions, IDOR, broken object level auth), modern frontend issues (DOM XSS, postMessage abuse, CSP bypass).

**HITL points:** any auth-bypass attempt, any payload that crosses into write/delete operations, any privesc attempt.

## Hekate — Active Directory

**Mandate.** AD enumeration, attack path discovery, kerberos attacks, ACL abuse. The most stateful agent.

**Tools.** BloodHound CE (queries via Cypher), SharpHound (collection), NetExec, Impacket (GetUserSPNs, GetNPUsers, secretsdump, etc.), Rubeus (via wrapped collection), certify (ADCS), Responder (relay attacks).

**Risk envelope.** T0–T5 with HITL above T4. T6 escalates to Charon.

**State management.** Hekate maintains a persistent attack graph for the engagement (BloodHound CE database). Each finding updates the graph. Replanning is cheap because the graph is the source of truth.

**Specialization:** AD CS attacks (ESC1-ESC11), kerberoast, asreproast, unconstrained delegation, RBCD, DCSync paths, certificate-template abuse.

## Charon — post-exploitation

**Mandate.** Lateral movement, privilege escalation, persistence, data access (proof-only). The agent with the highest signet scrutiny.

**Tools.** Sliver (wrapped), Mythic (optional), Impacket post-ex modules, BloodHound for new graph data after foothold.

**Risk envelope.** T0–T6. Every T4+ tool call requires HITL + dual-control. T7 architecturally unreachable.

**OPSEC linkage.** Charon coordinates closely with Sentinel. Every action is pre-vetted for burn risk. Sliver implant configurations are per-engagement (no reuse).

**Persistence rule.** All persistence mechanisms must be reversible and have a documented removal procedure. The engagement's `red_lines` typically include "no persistence beyond engagement window," which is enforced both by Charon's prompts and by `RemediationFreezeCheck` at engagement close.

**Cleanup.** Charon owns "engagement cleanup verification" — automated re-checks that all implants, tasks, registry entries, and accounts created during the engagement have been removed. Cleanup verification is the last gate before engagement enters `closed` state.

## Scribe — reporter

**Mandate.** Read engagement evidence; produce findings; produce customer deliverable. Never executes engagement tools. RECORD-stage only.

**Tools.** Template rendering (custom federal report format, SARIF generation, customer-format YAML), evidence bundle assembly, ATT&CK technique mapping, remediation prioritization.

**Risk envelope.** RECORD-stage only. Cannot trigger T1+ tool execution.

**Deliverables.**

- Executive summary (auto-drafted, human-edited)
- Technical findings (one per high+ finding, full reproduction steps)
- Evidence bundle (signed)
- ATT&CK technique heatmap
- Remediation prioritization (CVSS × EPSS × KEV × engagement-context)
- SARIF export for SAST/DAST tooling integration
- Replay package (sanitized commands)

**Why separate from execution agents:** the reporter agent reads the entire engagement evidence. Putting tool execution in the same process means a compromised reporter has the run of the engagement. Architectural separation.

## Sentinel — OPSEC watcher

**Mandate.** Adversarial review of every action. "Would this burn? Would this drift? Would this surprise the customer?" Read-only across the engagement; produces advisory envelopes that gate execution. Also responsible for **amendment-lifecycle monitoring**: pre-amendment operational sanity checks, post-amendment plan-invalidation detection, and cleanup-verification cross-checks before contractions take effect.

**Tools.** Read access to engagement state, the audit chain, the EDR class profile in `engagement.signet.yaml`, the amendment proposal queue, Charon's cleanup verification reports, and active agent reasoning chains.

**Risk envelope.** Read-only. Sentinel cannot execute tools, cannot write to memory, cannot modify findings, cannot sign amendments.

**Outputs.**

- `BurnRiskAdvisory` — flags pending tool calls likely to be detected by the target's EDR class.
- `DriftAdvisory` — flags reasoning drift in agent envelopes (paired with `ScopeDriftCheck`).
- `ConsistencyAdvisory` — flags engagement-wide inconsistencies (e.g., conflicting findings from different agents).
- `AmendmentReviewAdvisory` — pre-amendment evaluation. "Does this customer-requested change make operational sense given current engagement state?" Flags expansions that reference assets already discovered as customer-adjacent-but-foreign, contractions that would orphan active implants or live HITL commitments, ROE adjustments that conflict with already-filed findings, authority changes during in-flight high-tier operations.
- `AmendmentDriftAdvisory` — post-amendment plan invalidation. When an amendment lands mid-engagement, Strategist's prior plan and active agents' reasoning chains may reference now-OOS assets or stale tier ceilings. Sentinel scans active plans against the new policy version and flags every active step that references material the new policy excludes. Strategist replans before agents resume.
- `CleanupVerificationAdvisory` — pre-contraction cleanup cross-check. Before `AmendmentAuthorityCheck` permits a contraction to transition to apply, Sentinel cross-checks Charon's cleanup verification report against engagement state: every implant on now-OOS assets retired? every credential harvested from now-OOS systems flushed from cred-store? every persistence mechanism documented in the engagement's `cleanup_required` table cleared? Any failure prevents contraction transition.

**Integration.** Sentinel advisories feed into signet COMMITMENT and amendment-apply decisions:

- High-severity `BurnRiskAdvisory` raises a tool call's risk tier by one, potentially escalating from autonomous to HITL.
- `CleanupVerificationAdvisory` failure blocks contraction apply via `AmendmentAuthorityCheck`'s cleanup gate (see [04-SIGNET-INTEGRATION.md](04-SIGNET-INTEGRATION.md)).
- `AmendmentReviewAdvisory` is delivered to the customer-side approver alongside the amendment proposal — the operator-side "we have concerns" channel that the customer's AO sees before signing.
- `AmendmentDriftAdvisory` triggers Strategist replanning before agents resume execution under the new policy version. Audit chain captures the replan as a discrete event.

**OPSEC posture during amendment lifecycle.** Sentinel's amendment monitoring respects the engagement's `human_visible_alerts` setting. For true red team engagements where the customer's blue team is in the dark, advisories surface only to the engagement-side operator and AO; no traffic-pattern changes are introduced by the monitoring itself.

## Inter-agent message bus

NATS JetStream. Each agent subscribes to its inbox and a broadcast channel. Envelopes are structured:

```yaml
envelope:
  engagement_id: eng-2026-0517-acme
  message_id: msg-7f3a4b2c
  parent_message_id: msg-7f395a18
  trace_id: trace-2026-0517-001
  from_agent: auspex
  to_agent: hephaestus
  timestamp: 2026-05-17T14:23:11Z
  classification: UNCLASS//FOUO
  payload_type: phase_complete
  payload:
    phase: 1
    findings: [...]
    summary: "..."
  signature: <HMAC-SHA256>
```

Every envelope passes through signet INSPECTION before delivery. An envelope that fails (scope drift, classification mismatch, prompt injection in payload) is rejected; the recipient never sees it. The audit ledger captures the rejection.

## Inter-agent reasoning patterns

### ReAct vs ReWOO vs ToT

The agents do not all use the same reasoning pattern. Choice is per-role:

- **Strategist:** Tree-of-thoughts (deeper planning, multiple alternatives evaluated)
- **Auspex / Hephaestus:** ReAct (interleaved reasoning + action, broad and shallow)
- **Mercury / Hekate:** ReAct with state (each step references the engagement state graph)
- **Charon:** Plan-and-execute with explicit pre-flight (every action pre-validated by Sentinel before execution)
- **Scribe:** Retrieval-augmented generation only (no agent loop; structured RAG)
- **Sentinel:** Single-pass evaluation (low latency)

## Memory model

Two memory types:

### Structured engagement state (Postgres)

- Asset inventory (assets table, normalized)
- Findings (with provenance)
- Tool call ledger (with audit chain references)
- Phase state and dependencies
- Operator commitment receipts

### Vector engagement memory (Qdrant)

- Tool output summaries (chunked, embedded)
- Reasoning traces (per agent, per phase)
- Evidence excerpts
- Cross-engagement priors (per-customer, when authorized)

Agent memory access is signet-gated. Hekate cannot retrieve customer-A engagement memory while operating on customer-B's engagement (`ClassificationGateCheck` + per-engagement HMAC-keyed indexes).

## Concurrency and dependencies

Agents run concurrently within a phase but respect inter-phase dependencies declared by the Strategist's plan. Example timeline:

```
T+0:00  Strategist produces plan
T+0:01  Auspex starts phase 1 (passive recon)
T+0:30  Auspex completes passive; starts active recon (still phase 1)
T+1:00  Hephaestus starts phase 2 on partial Auspex output (streaming dependency)
T+2:00  Auspex completes phase 1
T+2:30  Mercury starts phase 3 on Hephaestus's web findings (HITL approval received)
T+3:00  Hekate starts phase 4 on Auspex's network inventory
...
T+8:00  Charon proposes phase 5 (post-ex); HITL+dual-control received
T+10:00 Sentinel raises BurnRiskAdvisory; engagement pauses; operator decides
```

The Strategist replans on signal: HITL refusals, scope drifts, BurnRiskAdvisory escalations, customer ROE updates mid-engagement.

## What an agent cannot do

This list is enforced architecturally, not by prompt:

- **Cannot escalate its own risk envelope.** Risk tiers are assigned by signet from the engagement policy; the agent has no API to raise them.
- **Cannot read another agent's signet config.** Agents are isolated.
- **Cannot write to the audit chain directly.** Audit writes are signet's responsibility.
- **Cannot bypass the inference router.** rigrun is the only path to inference; per-engagement classification rules apply.
- **Cannot persist state outside the engagement memory.** No filesystem writes outside its sandbox; no network access except to declared endpoints.
- **Cannot accept new credentials at runtime.** Credentials issued at engagement start; rotation requires operator commitment.

## Failure modes

| Failure | Effect | Recovery |
|---|---|---|
| Strategist produces invalid plan | Validator rejects; engagement remains in setup | Operator reviews objectives; re-runs Strategist |
| Auspex drift detected | `ScopeDriftCheck` aborts current step; engagement pauses | Operator confirms scope; resumes |
| Hephaestus references CVE not in NVD | Validator flags; finding marked low-confidence | Manual review |
| Mercury proposes auth-bypass | Always HITL; explicit operator commit required | Per-action approval |
| Hekate proposes DCSync without prior compromise | Sentinel BurnRiskAdvisory + HITL escalation | Operator decides |
| Charon proposes destructive action | Architecturally refused (T7) | Engagement scope re-discussion with customer |
| Scribe drafts finding with PII | `RegexOutputCheck` redacts; finding flagged | Manual review |
| Sentinel flag-storm (too many advisories) | Escalates to "all consequential actions HITL" mode | Operator triages |
| Amendment proposed mid-tool-call (race) | `AmendmentInFlightCheck` drains pending under old policy with timeout; new calls block during apply | Automatic; visible in audit chain via `policy_version_at_eval` |
| Contraction proposed with active implants | Sentinel `CleanupVerificationAdvisory` + `AmendmentAuthorityCheck` cleanup gate refuses transition | Charon executes pre-contraction cleanup; verification re-runs; transition resumes |
| Amendment lands mid-plan | Sentinel `AmendmentDriftAdvisory`; Strategist replans against new policy version before agents continue | Automatic replan; operator review if plan fundamentally changes |
| Customer-claimed amendment fails identity verification | `AmendmentAuthorityCheck` refuses; engagement enters `incident_review` state | OOB confirmation with original AO via SOW-listed phone; potential customer-side IR |
| Cleanup verification fails for a contraction | Engagement remains in `contraction_pending`; transition blocked indefinitely | Charon retries cleanup; operator escalates to customer if cleanup not achievable on customer-side assets |
| Operator-initiated amendment proposal expires uncountersigned | Auto-expires after engagement window or 72h (whichever sooner); operator notified | Operator decides: re-propose with stronger evidence, or skip the asset |
