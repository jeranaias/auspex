# 13 — Risk Register

> Honest accounting of what could go wrong, scored, with mitigations and triggers. Reviewed quarterly.

## Scoring

- **Likelihood:** L (low <20%), M (medium 20–60%), H (high >60%)
- **Impact:** I = 1 (recoverable in days), 2 (recoverable in weeks), 3 (recoverable in quarters), 4 (existential)

## Strategic risks

| ID | Risk | L | I | Mitigation | Trigger |
|---|---|---|---|---|---|
| S-01 | Co-founder gap (no senior offensive operator on founding team) | M | 4 | Active recruitment from Phase 0; defer Phase 1 commitment until on board | End of Phase 0 without identified candidate → pause P1 |
| S-02 | Wedge fails to differentiate (federal customer says "XBOW + on-prem cloud is good enough") | L | 4 | Architectural moat (scope-as-code + signet); validate with design partners before scaling | If first 3 design partners don't reference signet/scope-as-code as decisive → pivot |
| S-03 | XBOW or Horizon3 ships signet-equivalent | L | 3 | Compiler-design lead time (9–12 months); customer policy artifacts as switching cost; signet as substrate | Public announcement from competitor → accelerate scope-as-code spec publication |
| S-04 | Federal sales cycle exceeds runway | M | 4 | Conservative cash plan; design partner revenue Phase 1+; commercial parallel pipeline | Cash runway < 9 months from Phase 3 onward |
| S-05 | Foundation model commoditization erodes differentiation | M | 2 | Moat is governance, not capability; cheaper models help us | Continuous |
| S-06 | Capital markets turn against AI/security | M | 3 | Bootstrap-capable plan; revenue-funded growth target by Phase 4 | Track quarterly |

## Product risks

| ID | Risk | L | I | Mitigation | Trigger |
|---|---|---|---|---|---|
| P-01 | Signet integration creates unacceptable latency | L | 2 | Library-mode for hot paths; cheap-checks-first ordering; perf budgeted | p99 latency on signet checks > 50ms in benchmarks |
| P-02 | Wrapper proliferation outpaces test capacity | M | 2 | Strict CI test corpus per wrapper; deprecation lifecycle | Test corpus < 80% wrapper coverage |
| P-03 | Tool drift causes engagement failures (e.g., nmap upstream changes output format) | M | 1 | Schema validation per invocation; version pinning per engagement | Customer-affecting outage |
| P-04 | mycelium throughput insufficient for production engagements | L | 3 | Phase-staged throughput targets; cloud fallback for non-classified | Average phase-N engagement duration > 2× target |
| P-05 | Agent reasoning quality regression on model upgrade | M | 2 | Per-agent eval suites; canary deploys; old-model fallback | Eval regression > 10% on canary |
| P-06 | Evidence chain corruption | L | 4 | Tamper-evident HMAC; per-row signatures; offsite anchor | Customer reports verification failure |
| P-07 | Per-engagement HMAC key mishandling | L | 4 | HSM-backed master keys; well-defined rotation; audit on access | Any access not in audit chain |
| P-08 | Tool wrapper sandbox escape | L | 4 | Network namespaces + AppArmor/SELinux; periodic external pen-test of wrappers | Internal red team finds escape |

## Safety / misuse risks

| ID | Risk | L | I | Mitigation | Trigger |
|---|---|---|---|---|---|
| M-01 | Customer uses auspex against unauthorized targets | L | 4 | Scope-as-code requires signed authorization; OOSAddressCheck blocks; audit chain creates evidence; legal terms | Detected via audit anomaly, customer self-report, or law enforcement contact |
| M-02 | Stolen / leaked auspex deployment used in attacks | L | 4 | Per-customer build; license-server check-in (federal license offline-capable but bound to deployment); evidence-chain detection of cross-customer reuse | Telemetry anomaly or industry IOC |
| M-03 | Adversary compromises auspex update channel | L | 4 | Signed releases (cosign); reproducible builds; SBOMs; customer attestation | Signature mismatch on update |
| M-04 | Source code leak of proprietary modules | L | 3 | Compartmentalized repos; clearance-aware contributor access; commercial license discipline | Code seen in unauthorized repo |
| M-05 | Insider threat (Thornveil employee misuses access) | L | 4 | Per-engagement need-to-know; audit chain on internal access; dual-control on customer enclave deployments | Audit anomaly |
| M-06 | LLM drift produces a finding against an OOS asset that is then acted on | L | 3 | OOSAddressCheck at COMMITMENT (not just ADMISSION); ScopeDriftCheck; finding sign-off discipline | Customer-side detection |
| M-07 | Reputational damage from a publicized misuse incident | L | 4 | Closed distribution; explicit refusal of "anyone with credit card" sales; rapid response plan | Press attention or social media incident |

## Legal / regulatory risks

| ID | Risk | L | I | Mitigation | Trigger |
|---|---|---|---|---|---|
| L-01 | Export control violation (ITAR/EAR) | L | 4 | EAR ECCN 4D004 / 4E001 awareness; license review per international customer; legal counsel | Any non-US customer prospect |
| L-02 | Customer engagement triggers third-party legal complaint | L | 3 | Strict SOW/AuthLetter discipline; OOSAddressCheck; per-engagement legal review | Cease and desist or law enforcement contact |
| L-03 | Customer doesn't have authority to authorize testing they request | L | 3 | Authorization letter verification; sign-off chain documented | Customer escalation reveals authority gap |
| L-04 | Privacy / GDPR exposure on engagement evidence | L | 3 | Per-engagement data handling per customer's regime; PII redaction; customer-controlled retention | Privacy authority inquiry |
| L-05 | License non-compliance by customer (e.g., unauthorized concurrent users) | M | 1 | License server (offline-capable); periodic audit clauses | Customer audit reveals overuse |
| L-06 | Regulatory shift on AI-driven offensive cyber tools | M | 3 | Engagement with AI-policy stakeholders (NIST AI Risk Mgmt Framework, NTIA, agency CIOs) | Proposed rule with material impact |
| L-07 | Patent infringement claim against auspex | L | 3 | FTO analysis pre-launch; patent monitor program; defensive publication strategy | Patent claim or troll demand |
| L-08 | Patent encumbrance limiting our own protection (mycelium THRN-2026-022 spans into auspex) | L | 2 | Coordinate IP strategy across Thornveil products; clear assignment | Patent prosecution decision points |

## Operational risks

| ID | Risk | L | I | Mitigation | Trigger |
|---|---|---|---|---|---|
| O-01 | Key personnel loss (founder, co-founder, principal eng) | M | 3 | Documented architecture; cross-training; retention; equity vesting | 30-day notice from key | 
| O-02 | Customer enclave incident (auspex deployment compromised) | L | 4 | Defense in depth; customer-side IR plan integration; escrow agreement on incident data | Customer notifies of compromise |
| O-03 | Inference provider outage (Anthropic / OAI / Azure Gov) | M | 1 | Multi-provider routing via rigrun; mycelium fallback for some workloads | Provider-side outage > 4 hours |
| O-04 | Critical CVE in auspex itself | M | 3 | Aggressive vuln disclosure program; patch SLA per [SECURITY.md](../SECURITY.md); customer notification | Reported vuln with proven impact |
| O-05 | KB freshness drift (NVD ingestion fails silently) | L | 1 | Per-source freshness monitors; engagement freshness display; alerts | Lag exceeds threshold |
| O-06 | Mycelium dependency breaks under load | M | 2 | Load testing; cloud fallback; capacity planning | Per-engagement throughput < target |

## Financial risks

| ID | Risk | L | I | Mitigation | Trigger |
|---|---|---|---|---|---|
| F-01 | Pilot conversions below model | M | 3 | Conservative model assumptions; design partner pricing flexibility; commercial pipeline parallel | Conversion rate < 50% of plan |
| F-02 | Federal contract cycle stretches beyond runway | M | 4 | Conservative cash plan; revenue from design partners pre-conversion | Cash runway < 9 months from P3 |
| F-03 | Cloud inference cost per engagement exceeds bundled price | L | 1 | Mycelium adoption shifts cost; tiered routing; per-engagement budget caps | Engagement-level COGS > 25% of contract value |
| F-04 | Hardware appliance margin compression | L | 1 | Direct-from-OEM relationships; flexible config | Customer pushback on appliance pricing |

## Catastrophic risks (single-event existential)

| ID | Risk | Plan |
|---|---|---|
| C-01 | Auspex used in publicized unauthorized attack | Pre-prepared incident response plan; counsel on retainer; design-partner / customer notification cascade; transparent post-mortem; potential rebrand if reputational damage permanent |
| C-02 | Sovereign or state actor compromise of auspex update channel | Counsel + CISA / FBI engagement protocol; full audit and rebuild from clean source; customer notification; potential CVE coordination |
| C-03 | Cofounder departure or fundamental disagreement | Equity vesting + buyback provisions; documented architecture independent of any individual; succession candidates pre-identified |
| C-04 | Patent or copyright injunction against core technology | FTO analysis pre-emptive; defensive patent strategy; design-around budget reserved |
| C-05 | Foundation model provider revokes commercial use rights | Multi-provider; mycelium provides off-ramp; revenue-tested fallback model lineup |

## Quarterly review process

Each quarter:

1. Re-score each risk based on observed indicators
2. Add new risks discovered in quarter
3. Retire risks no longer applicable
4. Validate trigger thresholds against current data
5. Update mitigations based on lessons learned
6. Annual: external review by board / advisors

Risks above I=3 with H or M likelihood require active workstream tracking.

## Risk acceptance / risk transfer

Some risks are deliberately accepted:

- Slower revenue ramp from closed-beta distribution (vs self-serve) — accepted in exchange for misuse-risk reduction
- Higher per-engagement engineering effort (vs fully autonomous) — accepted in exchange for safety posture
- Federal sales cycle latency — accepted given the buyer profile

Some risks are transferred:

- Customer-side incident liability — contractually allocated; cyber liability insurance carried by customer (their incident, our compliant tooling)
- Vendor outage — multi-vendor routing absorbs provider outages
- Open-source dependency vulnerabilities — SCA monitoring + community patches; severity-driven response

## Open questions

- **Cyber liability insurance.** What coverage and at what cost? Recommendation: $5M coverage by Phase 3, $25M by Phase 6.
- **Counsel on retainer.** Generalist + specialist (export controls, federal contracting). Recommendation: by end of Phase 0.
- **Independent advisory board.** Composition and timing. Recommendation: 3-person board by Phase 3 (one federal cyber, one offensive sec, one compliance/legal).
