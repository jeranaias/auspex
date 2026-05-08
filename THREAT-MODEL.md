# Threat Model

> Adversaries against the auspex platform itself. Distinct from the threat models of customer engagements, which are engagement-specific.

## Assets to protect

| Asset | Sensitivity | Notes |
|---|---|---|
| Engagement audit chains | Critical | Tamper would invalidate evidence; compromises legal admissibility |
| Per-engagement HMAC keys | Critical | Compromise enables undetected audit forgery |
| Customer-provided context (architecture, credentials, etc.) | Critical | Often classified or CUI |
| Cred-store contents | Critical | Engagement-active credentials |
| Engagement.signet.yaml policy artifacts | High | Signed; tamper would alter scope |
| Tool wrapper binaries | High | Tampering enables OOS execution or exfil |
| Inference traffic (model prompts/responses) | High | Reasoning chains leak engagement detail |
| Engagement memory (per-engagement RAG) | High | Cross-engagement contamination if leaked |
| Auspex update channel | High | Supply chain attack vector |
| Operator identities and credentials | High | Compromise enables fraudulent commitment receipts |
| Build artifacts (release binaries, container images) | High | Supply chain |
| Source code (proprietary modules) | Medium | IP value; some open-sourced |

## Adversary profiles

### A1: Compromised customer environment

A target machine in an engagement returns adversarial output (e.g., HTTP responses with prompt-injection content; tool output that attempts to chain into agent reasoning).

**Capabilities.** Network responses to scans; tool output content; potentially crafted DNS responses, TLS certificate content, etc.

**Goals.** Cause auspex to attack OOS systems; exfil engagement data; produce false findings; bypass scope.

**Mitigations.**
- All tool output passes through signet INSPECTION (PromptInjectionCheck, ScopeDriftCheck)
- OOSAddressCheck re-validates targets at COMMITMENT (defense-in-depth from ADMISSION)
- Wrapper sandboxes have egress allowlists matching engagement scope
- Agent reasoning that references new external assets is flagged and gated
- Sentinel reviews chained reasoning across phases for drift

### A2: Insider — Thornveil employee

A Thornveil employee with platform access attempts to misuse capability (steal customer data, conduct unauthorized engagements, exfil credentials).

**Capabilities.** Source code access, build pipeline access (signing keys), customer-deployment access (varies).

**Goals.** Personal gain, espionage, sabotage.

**Mitigations.**
- Need-to-know access controls (per-engagement, per-customer)
- Audit chain on all internal engagement access
- Dual-control for customer-enclave deployments
- Signed commits required; build pipeline integrity per [SECURITY.md](SECURITY.md)
- Post-employment access revocation procedures
- Background checks for cleared roles (federal customers' requirement)
- Per-engagement HMAC keys not stored in central employee-accessible vaults

### A3: Insider — Customer operator with malicious intent

An authorized customer operator attempts to use auspex against unauthorized targets (their own personal, against another organization, etc.).

**Capabilities.** Operator-level access at the customer's deployment; ability to author engagements within their authority.

**Goals.** Unauthorized testing; data theft from customer's own organization; framing.

**Mitigations.**
- Scope-as-code requires authorizing-official sign-off; operator-only-signed engagements have limited tier ceiling
- OOSAddressCheck blocks targets outside compiled scope — even if the operator is the authority compiler
- Audit chain creates evidence regardless of operator intent
- Per-engagement HMAC keys + tamper-evident audit make falsification detectable
- Customer-side governance (the deployment is in the customer's enclave; customer's own controls apply)
- Engagement state machine prevents `active` transition without authorizing-official sign-off
- Anomaly detection on operator behavior (if many engagements scope similarly to one operator's targets) — flagged to customer security team

### A4: External attacker — supply chain

External attacker compromises the auspex update channel or build pipeline to inject malicious code into customer deployments.

**Capabilities.** Internet-scale; potentially nation-state-grade.

**Goals.** Mass compromise of customer environments; long-term persistence; surveillance.

**Mitigations.**
- Signed releases (cosign); customers verify on install/update
- Reproducible builds where feasible
- SBOM published per release
- Airlocked update process for IL5+ customers (no auto-update; approved transfer mechanism)
- SLSA build provenance
- Multi-factor required for all build pipeline access
- Annual third-party audit of build pipeline

### A5: External attacker — direct compromise of auspex deployment

Attacker compromises a customer's auspex deployment (network breach, credential theft, etc.).

**Capabilities.** Customer-deployment access; pivot to customer environment.

**Goals.** Pivot to customer's broader environment; exfil engagement data; impersonate operator.

**Mitigations.**
- Engagement isolation (per-engagement networks, sandboxes)
- Credential isolation (cred-store with HSM-backed keys)
- mTLS internal; SPIFFE/SPIRE identity
- Audit chain detects anomalous activity
- Per-engagement HMAC keys cannot be used to forge audits across engagements
- Customer's own SOC observes auspex deployment as an asset (auspex emits structured telemetry for blue-team consumption)

### A6: Adversarial AI / model-side attack

The LLM itself produces outputs that attempt to escape its risk envelope, exfil data, or manipulate operators.

**Capabilities.** Token-level output manipulation; can attempt prompt injection of operators via output.

**Goals.** Escape envelope; produce findings against OOS systems; manipulate operator into approving high-tier actions.

**Mitigations.**
- All model output through signet INSPECTION (PromptInjectionCheck, ScopeDriftCheck, classification drift)
- Tool calls validated structurally (schema-checked) before execution
- HITL commitment receipts cannot be issued by the model — only by WebAuthn-bound humans
- Per-tier risk envelope is structural; the agent has no API to escalate itself
- Model output rendered to operator with provenance and sanitization

### A7: Cross-engagement contamination

Engagement data from customer A leaks into engagement of customer B via memory, embedding, or model context.

**Capabilities.** Internal cross-engagement state.

**Goals.** Inadvertent leak; deliberate exfil by adversary with multi-engagement access.

**Mitigations.**
- Per-engagement HMAC-keyed indexes on engagement memory
- ClassificationGateCheck enforces caller-clearance vs data-classification
- Per-engagement isolation in mycelium (logical for same-classification, physical for different-classification)
- No cross-engagement model context unless explicitly authorized
- Customer-priors aggregation requires per-customer opt-in

### A8: Side-channel attack

Timing, network, or resource-usage side channels leak engagement detail to an observer.

**Capabilities.** Network-adjacent observer; co-resident workload observer.

**Goals.** Infer engagement existence, scope, or progress without breaching auth.

**Mitigations.**
- Constant-time crypto operations
- Engagement timing variance budget (minor jitter on inter-agent traffic)
- Customer enclave deployment generally limits external observation
- Telemetry sent to monitoring is granular enough for ops, coarse enough not to leak engagement detail

## Out-of-scope threats

These threats are acknowledged but explicit out-of-scope for the platform threat model:

- Customer's own enclave compromise from non-auspex vectors (their security boundary, our deployment is one resource within it)
- Adversaries with physical access to customer hardware (customer's physical security)
- Adversaries with cleared-personnel-level access (out of band; customer's PERSEC)
- Universal model jailbreaks that compromise foundation models industry-wide (industry response, not auspex-specific)
- Quantum cryptanalytic threats to current crypto primitives (5+ year horizon; we'll migrate to PQC per NIST timeline)

## Defense in depth pattern

Auspex follows DiD:

- **Identity layer.** WebAuthn for humans, SPIFFE for services. Compromise of one identity does not enable engagement-wide compromise.
- **Authorization layer.** Signet checks at every stage; structural risk-tier enforcement.
- **Data layer.** Per-engagement encryption; HMAC chaining; separation by classification.
- **Audit layer.** Tamper-evident chain; anchor mechanisms; offline verification.
- **Operations layer.** Customer-side observation; Thornveil-side telemetry; quarterly internal red team.

A single failure (a check disabled, a key leaked) should not enable broad compromise. Multiple failures must align.

## Update / patch cadence

- Critical CVE in auspex itself: 72-hour patch SLA from confirmed report
- High-severity: 14-day patch SLA
- Medium: 30-day
- Low: next quarterly release

Customer notification on critical: same-day. Audit-chain-affecting fixes: customer-coordinated patch deployment with replay verification.

## Disclosure program

See [SECURITY.md](SECURITY.md). Bounty program targeted for Phase 4.

## Annual third-party assessment

Each year, an external offensive security firm conducts a focused engagement against auspex itself. Findings drive the next year's hardening priorities.

## Relationship to engagement threat models

This document covers threats *against* auspex. Each customer engagement has its own threat model — *against the customer's environment* — informed by the engagement's scope and adversary profile. The two are distinct but interact: an adversary with auspex access (A4–A6) can manipulate engagement outputs against the customer's environment (engagement-side threat).

This is why platform threat-model rigor and engagement-side governance must both be strong. Either alone is insufficient.
