# Glossary

> Terminology reference. Architecture is dense; this is the place to look up an unfamiliar term without reading three documents.

## Notation

- **bold** terms are defined in this glossary
- `code` references files, types, or commands
- → marks "see also" cross-references
- _italics_ mark loose synonyms

---

## A

**ADMISSION** — First of four [signet](#s) stages. Runs before a request reaches the model. Refusal here means the model never sees the request. Contains: scope checks, classification gate, time window, rate limit, identity verification. → [04-SIGNET-INTEGRATION.md](04-SIGNET-INTEGRATION.md)

**Advisory** — Output type from [Sentinel](#s). Read-only signal that gates execution decisions but never executes anything itself. Six types: BurnRiskAdvisory, DriftAdvisory, ConsistencyAdvisory, AmendmentReviewAdvisory, AmendmentDriftAdvisory, CleanupVerificationAdvisory.

**Agent (auspex)** — One of eight specialist processes that operate inside the [signet](#s) envelope. Each has its own risk envelope and signet configuration. → [03-AGENT-ROLES.md](03-AGENT-ROLES.md)

**Amendment** — Mid-engagement change to an active [engagement policy](#e). Five shapes (Expansion, Contraction, Re-classification, ROE adjustment, Authority change), each with shape-specific signing authority and in-flight semantics. → [02-SCOPE-AS-CODE.md](02-SCOPE-AS-CODE.md)

**AmendmentAuthorityCheck** — Signet check at ADMISSION that validates amendment requests (identity verification, shape-specific gates, fast-path/slow-path routing). → [04-SIGNET-INTEGRATION.md](04-SIGNET-INTEGRATION.md)

**AmendmentInFlightCheck** — Signet check at COMMITMENT that manages tool call evaluation during amendment apply windows (drain old / block new / annotate version). → [04-SIGNET-INTEGRATION.md](04-SIGNET-INTEGRATION.md)

**AO (Authorizing Official)** — The customer-side authority who signs an engagement into existence and signs amendments. For federal customers, the AO is the official accepting risk on behalf of the customer organization (ATO context).

**ATO (Authority to Operate)** — Federal authorization to deploy and use a system in a given environment. Auspex's federal sales motion routes through customer ATOs.

**Auspex** — The platform; also the code name for the recon agent specifically. Roman augur who interpreted signs (recon parallel) under priestly authority (signet parallel). When ambiguous, "the platform" vs "the recon agent" is clarified by context.

**Authorization Letter** — Customer-side document delegating authority to perform offensive testing within stated scope. Compiled into [scope-as-code](#s) at engagement start; hash retained in audit chain.

---

## B

**BloodHound CE** — Open-source AD attack-path analysis. Wrapped by auspex's `bloodhound-mcp`; consumed primarily by the [Hekate](#h) agent. → [08-TOOL-FABRIC.md](08-TOOL-FABRIC.md)

**Burn class** — Detectability axis for tool calls (low / medium / high / critical against a given EDR class). Independent of risk tier. Feeds [BurnRiskCheck](#b). → [08-TOOL-FABRIC.md](08-TOOL-FABRIC.md)

**BurnRiskAdvisory** — Sentinel output flagging a pending tool call likely to be detected. May escalate the call's risk tier. → Sentinel

**BurnRiskCheck** — Signet check at COMMITMENT that consults a tool×EDR-class burn-score table; can refuse or escalate. → [04-SIGNET-INTEGRATION.md](04-SIGNET-INTEGRATION.md)

---

## C

**Capability bounding** — Architectural principle: don't ask the model to follow rules; make rules unreachable from the model's action space. Foundational design choice for auspex and signet.

**Charon** — Code name for the [post-exploitation agent](#p). Highest signet scrutiny; HITL+dual-control above T4; T7 architecturally unreachable. Greek ferryman of the dead — operates at the threshold.

**Classification gate** — Signet check that enforces caller clearance ≥ data classification. Architectural; the forwarding decision can't be constructed when caller-clearance < data-classification.

**ClassificationGateCheck** — Signet's classification enforcement check. Used as-is by auspex.

**CleanupVerificationAdvisory** — Sentinel output cross-checking Charon's cleanup report against the engagement's cleanup_required table before contraction transitions. → [03-AGENT-ROLES.md](03-AGENT-ROLES.md)

**cleanup_only** — Wrapper schema flag declaring a wrapper exists solely to satisfy cleanup obligations. Privileged; abuse-validated against engagement audit chain. → [08-TOOL-FABRIC.md](08-TOOL-FABRIC.md)

**cleanup_required (table)** — Engagement-state table built from wrapper `produces_artifacts` declarations. Consulted at engagement close and scope contraction. → [08-TOOL-FABRIC.md](08-TOOL-FABRIC.md)

**CMMC (Cybersecurity Maturity Model Certification)** — DoD program for DIB contractor cybersecurity maturity. Auspex targets Level 2 by Phase 1, Level 3 by Phase 5. → [10-COMPLIANCE.md](10-COMPLIANCE.md)

**COMMITMENT** — Third of four [signet](#s) stages. Runs when the model emits a tool call; gates execution. Contains: tool-call risk-tier, HITL escalation, burn-risk, in-flight policy version.

**Commitment receipt** — WebAuthn-signed authorization to fire a tool call requiring HITL. Bound to specific tool call (params hashed); not transferable.

**ConsistencyAdvisory** — Sentinel output flagging engagement-wide inconsistencies (conflicting findings from different agents). → Sentinel

**Contraction** — One of five [amendment shapes](#a). Removes in-scope assets, lowers tier ceiling, advances end-time. Operationally hazardous — triggers cleanup phase before transition. → [02-SCOPE-AS-CODE.md](02-SCOPE-AS-CODE.md)

**ContinuingConsentCheck** — Signet check that periodically re-validates operator authority during long-running engagements.

**Cred-store** — Engagement-scoped credential vault. HSM-backed master key; per-engagement keys. Agents request scoped handles, never raw values. → [06-MODULES.md](06-MODULES.md)

**CUI (Controlled Unclassified Information)** — Federal data classification subject to DFARS 252.204-7012 and similar handling requirements.

**CVSS / EPSS / KEV** — Vulnerability scoring/cataloging:
- **CVSS** (Common Vulnerability Scoring System) — severity score (0–10)
- **EPSS** (Exploit Prediction Scoring System) — probability of exploitation in next 30 days
- **KEV** (Known Exploited Vulnerabilities) — CISA catalog of vulns under active exploitation

→ [07-KNOWLEDGE-FABRIC.md](07-KNOWLEDGE-FABRIC.md)

---

## D

**D3FEND** — MITRE counterpart to ATT&CK; defensive technique catalog. Used for remediation reference in findings.

**DFARS 252.204-7012** — DoD contract clause requiring CUI handling controls. Auspex meets DFARS when deployed in customer's DFARS-compliant environment.

**DriftAdvisory** — Sentinel output flagging reasoning drift in agent envelopes. Pairs with ScopeDriftCheck. → Sentinel

**Dual-control** — Two-person sign-off requirement for high-tier operations (T5+ by default). Both signers WebAuthn-bind their commitment; receipt cannot ratify with only one.

---

## E

**EDR class** — Customer-side detection capability tier (legacy_av / edr / xdr / modern_xdr). Drives BurnRiskCheck table lookups.

**Engagement** — Discrete offensive security engagement against a customer environment. The unit of policy, audit, and reporting.

**Engagement state machine** — States: `draft → authorized → active ⇄ paused → contraction_pending → cleanup → active (under new policy) → closed → archived`. Transitions are themselves audited.

**EngagementWindowCheck** — Signet check at ADMISSION that enforces test hours, blackouts, and effective_start/effective_end.

**ExpertDrivenDevelopment (EDD)** — Open-source methodology Jesse published for AI-assisted development training of DoW personnel. Frames the operator-led/AI-augmented user model.

**Expansion** — One of five [amendment shapes](#a). Adds in-scope assets, extends time window, raises tier ceiling. Lowest-risk shape; fast-paths within pre-authorized superset.

---

## F

**FCOS (Fully Convolutional One-Stage)** — Object detection architecture used in ThermalHawk-Nano. Not auspex-specific; appears in cross-references.

**FedRAMP** — Federal Risk and Authorization Management Program. Standard for cloud security authorization. Auspex targets Moderate by Phase 5, High by Phase 7. → [10-COMPLIANCE.md](10-COMPLIANCE.md)

**FFRDC** — Federally Funded Research and Development Center (MITRE, Lincoln Lab, Aerospace, Sandia, etc.). Federal customer category for auspex.

---

## H

**Havoc** — Open-source C2 framework. Wrapped by auspex's `havoc-mcp` if customer brings it; we don't ship implants.

**Hekate** — Code name for the [Active Directory agent](#a). Most stateful agent; maintains BloodHound CE database per engagement. Greek goddess of crossroads/magic.

**Hephaestus** — Code name for the [vulnerability identification agent](#v). Greek god of forge and craft (constructs the vulnerability map).

**HITL (Human-in-the-Loop)** — Pattern where consequential actions require human approval. In auspex: T4+ tool calls require HITL commitment receipts; T5+ require dual-control.

**HITLCommitmentCheck** — Signet check at COMMITMENT that requires WebAuthn-signed commitment receipts before T4+ tool calls fire.

**HMAC chain** — Audit log integrity mechanism. Each row's HMAC links to prior row's HMAC; tampering with any row breaks own + all subsequent links. Detection on first verification.

**HSM (Hardware Security Module)** — Tamper-resistant cryptographic device. Holds master keys; performs key operations without exposing key material.

---

## I

**IL (Impact Level)** — DoD classification tier:
- **IL2** — UNCLASS
- **IL4** — UNCLASS / CUI
- **IL5** — Sensitive UNCLASS / CUI / NSS
- **IL6** — SECRET
- **IL7** — TS/SCI

→ [10-COMPLIANCE.md](10-COMPLIANCE.md)

**Implant** — Persistent foothold deployed by C2 framework. Auspex never ships implants; orchestrates customer-owned C2 (Sliver, Mythic, Havoc).

**INSPECTION** — Second of four [signet](#s) stages. Runs on every chunk as the model streams output. Contains: scope drift, classification drift, PII redaction, prompt injection.

---

## K

**KB (Knowledge Base)** — One of two senses:
1. The platform's [knowledge fabric](#k) (CVE/EPSS/KEV/ATT&CK/OSINT/engagement memory). → [07-KNOWLEDGE-FABRIC.md](07-KNOWLEDGE-FABRIC.md)
2. mycelium's mission knowledge base feature (drop docs in folder, AI knows). Used for per-engagement KB at IL5+. → [05-MYCELIUM-INTEGRATION.md](05-MYCELIUM-INTEGRATION.md)

**Knowledge fabric** — Auspex's unified retrieval API over six knowledge sources, classification-gated. → [07-KNOWLEDGE-FABRIC.md](07-KNOWLEDGE-FABRIC.md)

---

## M

**MCP (Model Context Protocol)** — Anthropic's tool interface protocol. Auspex wraps every operator tool as an MCP server. Auspex extends MCP with namespaced metadata (risk tier, burn class, cleanup obligations).

**Mercury** — Code name for the [web application agent](#w). Roman messenger god / commerce / boundaries (apropos for web/API).

**Mycelium** — Thornveil's distributed local-first inference platform (Gemma-4-class MoE). Auspex's IL5 inference path. Sister project. → [05-MYCELIUM-INTEGRATION.md](05-MYCELIUM-INTEGRATION.md)

**Mythic** — Open-source C2 framework with modular agents. Wrapped by auspex's `mythic-mcp` if customer brings it.

---

## N

**NetExec (formerly CrackMapExec / nxc)** — AD enumeration and attack tool. Wrapped by auspex's `netexec-mcp`. Used by Hekate.

**NIST 800-53** — U.S. federal security control catalog (Rev 5 current). Auspex's compliance baseline. → [10-COMPLIANCE.md](10-COMPLIANCE.md)

**NIST 800-171** — Subset of 800-53 controls applicable to non-federal handling of CUI. DFARS-required for DoD contractors.

**NVD (National Vulnerability Database)** — NIST-maintained CVE catalog. Auspex mirrors NVD for engagement-side queries.

---

## O

**OOB (out-of-band)** — Communication channel separate from the primary one. Auspex requires OOB callback verification (typically phone) for amendment requests after a configurable threshold; mitigates BEC-style impersonation.

**OOS (Out-of-Scope)** — Asset or operation outside the engagement's permitted bounds. Refused architecturally by `OOSAddressCheck`.

**OOSAddressCheck** — Signet check at ADMISSION (and re-run at COMMITMENT for defense-in-depth) that refuses tool calls targeting addresses outside engagement scope.

**OPSEC** — Operations security. In auspex: minimizing detectable engagement signal. Owned operationally by Sentinel.

**Operator** — A human authorized to drive an auspex engagement. Distinct from agents (which are processes) and from customers (who own the target environment).

**OSCP** — Offensive Security Certified Professional. Industry-standard offensive security cert; reference benchmark for senior operator capability.

---

## P

**Pause** — First-class engagement operation that preserves prior policy verbatim and stops tool execution. Distinct from Amendment (which changes scope). Resume returns to identical pre-pause policy.

**Persistence** — Mechanism for maintaining access across reboots/sessions on a target. Auspex's `red_lines` typically forbid persistence beyond engagement window. Cleanup obligations declare per-persistence-kind cleanup methods.

**Policy version** — Numbered revision of an engagement's signet policy. Each amendment produces a new version. Every audit row records `policy_version_at_eval`.

**Post-exploitation** — Activities after initial compromise (lateral movement, privesc, data access). Charon's domain. T6 with HITL+dual-control by default.

**Praetor** — Placeholder code name for the senior offensive operator co-founder role. AI-acted by Claude during development. → [feedback_praetor_mode.md](../../../../Users/jesse/.claude/projects/C--Windows-system32/memory/feedback_praetor_mode.md) in operator memory

**Pre-authorized superset** — At engagement start, the AO declares an envelope of permitted amendments. Within the envelope, expansions and time-window extensions fast-path with operator-only commitment.

**produces_artifacts** — Wrapper schema block declaring engagement-side side-effects with cleanup methods and verification predicates. Feeds the engagement's cleanup_required table.

**PromptInjectionCheck** — Signet check at ADMISSION that detects prompt-injection patterns in input.

---

## R

**RECORD** — Fourth of four [signet](#s) stages. Runs after response completes; writes audit rows. Never modifies delivered response.

**Re-classification** — One of five [amendment shapes](#a). Asset moves between tier buckets (e.g., subnet moves from T2-max to T4-max).

**RegexContentCheck / RegexOutputCheck** — Signet checks that block or redact regex-matching content. RegexContentCheck runs at ADMISSION (input); RegexOutputCheck at INSPECTION (output).

**RemediationFreezeCheck** — Signet check at ADMISSION that refuses post-exploitation during customer remediation freeze windows.

**Replay package** — Sanitized, parameter-only command log enabling reproduction without raw output. Customer's blue team can re-run scans to validate fixes. → [09-REPORTING-AND-EVIDENCE.md](09-REPORTING-AND-EVIDENCE.md)

**rigrun** — Thornveil's classification-aware LLM router. Routes auspex inference requests by engagement classification. Sister project.

**Risk tier (T0–T7)** — Auspex's tool-call taxonomy:
- **T0** Pure passive (whois, DNS, OSINT)
- **T1** Light active recon (single SYN, banner)
- **T2** Active recon (full scan, dir bust)
- **T3** Vuln check (non-exploitative)
- **T4** Low-impact exploit (read-side)
- **T5** Exploitation with write
- **T6** Post-exploitation
- **T7** Destructive (architecturally unreachable)

→ [04-SIGNET-INTEGRATION.md](04-SIGNET-INTEGRATION.md)

**ROE (Rules of Engagement)** — Customer-defined rules for an offensive engagement. Compiled into scope-as-code. Red lines, HITL approver lists, dual-control thresholds.

**ROEViolationCheck** — Signet check at ADMISSION that enforces engagement-specific red lines (no social engineering, no physical, no persistence beyond window, etc.).

---

## S

**Sandbox** — Per-engagement isolated environment for tool wrapper execution. Network namespace + AppArmor/SELinux + resource limits + egress allowlist matching engagement scope.

**SARIF (Static Analysis Results Interchange Format)** — De-facto interchange format for security findings. Auspex exports to SARIF 2.1.0. → [09-REPORTING-AND-EVIDENCE.md](09-REPORTING-AND-EVIDENCE.md)

**SBOM (Software Bill of Materials)** — Inventory of components in a software release. CycloneDX format; published per auspex release.

**Scope-as-code** — Auspex's compiler from SOW + AuthLetter + ROE → `engagement.signet.yaml` policy artifact. The architectural moat. → [02-SCOPE-AS-CODE.md](02-SCOPE-AS-CODE.md)

**ScopeDriftCheck** — Signet check at INSPECTION that detects scope drift in agent reasoning chains and stream output.

**Scribe** — Code name for the [reporter agent](#r). RECORD-stage only; never executes engagement tools. Reads evidence; produces customer deliverable.

**Sentinel** — Code name for the [OPSEC agent](#o). Read-only across engagement; produces six advisory types. Watches burn risk, drift, consistency, amendment lifecycle, cleanup verification.

**Signet** — Thornveil's capability gate for LLM agents. The model proposes; signet authorizes. Four stages, HMAC-chained audit, custom check plugins. Auspex is the first first-class consumer. Sister project. → [04-SIGNET-INTEGRATION.md](04-SIGNET-INTEGRATION.md)

**Signet stage** — One of four pipeline stages: ADMISSION, INSPECTION, COMMITMENT, RECORD. Each has fail-closed semantics; refusal at stage N short-circuits N+1...M.

**Sliver** — BishopFox's open-source C2 framework. Wrapped by auspex's `sliver-mcp` if customer brings it; we don't ship implants.

**SOW (Statement of Work)** — Customer-vendor document defining scope and terms of engagement. Compiled into scope-as-code; hash retained in audit chain.

**SPIFFE/SPIRE** — Service identity framework. Used for service-to-service mTLS authentication inside auspex deployments.

**Strategist** — Code name for the [planning agent](#p). T0 only — never executes tools. Produces plans dispatched by orchestrator.

**Superset** → Pre-authorized superset

---

## T

**T0–T7** → Risk tier

**ThermalHawk-Nano** — Thornveil's thermal UAV detection model (CVPR-class research). Not auspex-specific; appears in cross-references.

**Thornveil** — Jesse's company. Defense-AI portfolio: Meridian (autopilot), Mycelium (inference), Signet (gate), DroneBane (counter-UAS), TRAVERSE (S&T decision), ThermalHawk (detection), CAIRN (CB sensors), SPIRE (logistics), Aurora (acoustic), Vanguard (USV), Auspex (this).

**Tool fabric** — Layer of MCP-wrapped operator tools. Per-engagement sandboxed. → [08-TOOL-FABRIC.md](08-TOOL-FABRIC.md)

**ToolCallInspectorCheck** — Signet check at COMMITMENT that gates tool calls by risk tier and tool allowlist.

**TS/SCI** — Top Secret / Sensitive Compartmented Information. Highest standard clearance level for U.S. federal personnel. IL7 environments require TS/SCI cleared personnel.

---

## W

**WebAuthn** — Web Authentication standard for hardware-backed authentication. Required for operator commitment receipts and amendment signatures. Mitigates phishing/BEC.

**WORM (Write Once, Read Many)** — Storage class allowing writes but preventing modification. Used for audit chain storage (S3 Object Lock, immudb). Required for federal audit retention.

**Wrapper (tool)** — MCP server adapting an operator tool's interface to schema-validated, signet-gated calls. Each wrapper declares risk tier, burn class, side effects, cleanup obligations. → [08-TOOL-FABRIC.md](08-TOOL-FABRIC.md)

---

## Cross-cutting concepts

**The four-stage signet model.** ADMISSION → INSPECTION → COMMITMENT → RECORD. Memorize this; it's the spine of every architectural decision in auspex.

**The five amendment shapes.** Expansion / Contraction / Re-classification / ROE adjustment / Authority change. Each has shape-specific signing, validation, and in-flight semantics. Treating them homogeneously is the field-experience-derived gotcha that PR #1 fixes.

**The eight agents.** Strategist / Auspex / Hephaestus / Mercury / Hekate / Charon / Scribe / Sentinel. Each has a different signet envelope. Specialization is a feature, not a complication.

**The two axes of tool calls.** Risk tier (reversibility / scope of effect) and burn class (detectability). Independent. Operator policy decides escalation per axis.

**The three trust boundaries.** Model output (treat as adversarial), tool output (treat as adversarial), customer-provided context (trust per classification). Defense in depth with signet checks at each.

---

## Cross-document index

| If you want to know about… | Read… |
|---|---|
| Why this exists | [00-VISION-AND-WEDGE.md](00-VISION-AND-WEDGE.md) |
| System architecture | [01-ARCHITECTURE.md](01-ARCHITECTURE.md) |
| Scope-as-code compiler & amendments | [02-SCOPE-AS-CODE.md](02-SCOPE-AS-CODE.md) |
| Agent roles, signet envelopes, advisories | [03-AGENT-ROLES.md](03-AGENT-ROLES.md) |
| Signet integration, custom checks | [04-SIGNET-INTEGRATION.md](04-SIGNET-INTEGRATION.md) |
| Mycelium / local-first inference | [05-MYCELIUM-INTEGRATION.md](05-MYCELIUM-INTEGRATION.md) |
| Module breakdown | [06-MODULES.md](06-MODULES.md) |
| Knowledge sources, retrieval | [07-KNOWLEDGE-FABRIC.md](07-KNOWLEDGE-FABRIC.md) |
| Tool wrappers, cleanup obligations | [08-TOOL-FABRIC.md](08-TOOL-FABRIC.md) |
| Customer deliverable, evidence | [09-REPORTING-AND-EVIDENCE.md](09-REPORTING-AND-EVIDENCE.md) |
| NIST/FedRAMP/IL5/CMMC compliance | [10-COMPLIANCE.md](10-COMPLIANCE.md) |
| Phases, milestones | [11-ROADMAP.md](11-ROADMAP.md) |
| GTM, pricing, channel | [12-GTM.md](12-GTM.md) |
| Risk register | [13-RISK-REGISTER.md](13-RISK-REGISTER.md) |
| Competition teardown | [14-COMPETITION.md](14-COMPETITION.md) |
| Open decisions | [OPEN-DECISIONS.md](OPEN-DECISIONS.md) |
| Threats against the platform | [../THREAT-MODEL.md](../THREAT-MODEL.md) |
| Export controls | [../EXPORT_CONTROLS.md](../EXPORT_CONTROLS.md) |
| Vulnerability disclosure | [../SECURITY.md](../SECURITY.md) |
| Operator hardening | [operator-hardening.md](operator-hardening.md) |

---

This glossary is a working reference; submit additions and corrections as PRs against `docs/glossary.md`.
