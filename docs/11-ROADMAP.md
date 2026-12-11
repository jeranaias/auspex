# 11 — Roadmap

> Phases 0 through 8. MVP through GA. Honest about timing.

## Phase 0 — Foundation (months 0–3)

**Goal.** Substrate. No agents yet. Just the policy plane and signet integration.

**Deliverables.**

- Engagement Control Plane (Go) — engagement state machine, policy artifact storage
- `auspex-policyc` — scope-as-code compiler
- Schema definitions (engagement YAML, signet policy YAML, evidence bundle)
- Signet plugin pack (`OOSAddressCheck`, `EngagementWindowCheck`, `BurnRiskCheck` skeleton, `ROEViolationCheck`, `RemediationFreezeCheck`, `HITLCommitmentCheck`)
- Audit chain integration with signet
- CLI v0 — engagement create, policy compile, status
- Single-host dev deployment (docker-compose)
- CI: tests, lint, signed builds, SBOM
- Threat model document
- Initial compliance mapping

**Exit criteria.**

- Spin up an engagement, compile policy, refuse OOS calls. No agent, just gates.
- Signet upstream PRs accepted for new check types.
- A test customer (internal Thornveil engagement against Thornveil's own infra) demonstrates the gate works.

**Team.** Founder (engineering) + 1 senior platform engineer + 0.25 FTE compliance lead.

**Co-founder gating.** Identify the senior offensive operator co-founder by end of Phase 0. Phase 1 commits real engineering against an offensive product roadmap; without the co-founder, we're guessing.

## Phase 1 — Recon Auspex (months 3–6)

**Goal.** First working agent. Recon only. T0–T2.

**Deliverables.**

- `strategist` agent skeleton (planning only, no execution)
- `auspex` agent (recon)
- `sentinel` agent skeleton (advisory output only)
- Tool wrappers: nmap, masscan, httpx, ffuf, subfinder, amass, gowitness
- KB v1: NVD + CVE structured ingest
- Inference Fabric integration via rigrun (with mycelium and shared cloud routes)
- Engagement memory (Qdrant + Postgres)
- CLI v1 — engagement run, agent status, finding browse
- Operator UI v0 — Next.js, find/edit findings

**Exit criteria.**

- Run a full recon engagement against a real authorized target end-to-end, signet-gated, evidence chain produced.
- Two design partner engagements completed under SOW.
- Co-founder onboarded with engagement attribution rights.

**Team.** + 2 platform engineers + 1 ML/agent engineer.

## Phase 2 — Vuln + Web (months 6–9)

**Goal.** Hephaestus + Mercury. T3–T4 (web read-side only).

**Deliverables.**

- `hephaestus` agent (vuln id)
- `mercury` agent (web app + API)
- Tool wrappers: nuclei, Burp Pro integration, ZAP, sqlmap (read-only modes), custom REST/GraphQL fuzzer
- KB v2: + KEV + EPSS + ExploitDB + ATT&CK/D3FEND
- Reporting v1 — Scribe agent (drafts only, structured templates)
- HITL commitment workflow (web console)
- SOC 2 Type I evidence collection started
- IL2 deployment posture documented

**Exit criteria.**

- Run an external pentest end-to-end with web findings, evidence-chained reports.
- Five design partner engagements completed.
- One commercial pilot signed.

**Team.** + 1 web testing specialist (offensive sec hire) + 1 frontend engineer.

## Phase 3 — Active Directory (months 9–12)

**Goal.** Hekate. T0–T5 with HITL above T4.

**Deliverables.**

- `hekate` agent
- Tool wrappers: BloodHound CE, SharpHound, NetExec, Impacket, certipy, custom Cypher templates
- BloodHound CE database lifecycle per engagement
- ADCS attack chain support
- Cred store v1
- Reporting v2 — full federal report format support
- SOC 2 Type II in progress

**Exit criteria.**

- Run an internal pentest with full AD chain end-to-end.
- Eight design partner engagements; two commercial pilots active.
- ISO 27001 audit started.

**Team.** + 1 AD/Windows internals specialist + 1 senior offensive operator.

## Phase 4 — Reporting + ISO 27001 (months 12–15)

**Goal.** Federal-grade deliverable + commercial compliance.

**Deliverables.**

- Full Scribe agent with all federal report formats
- Customer-format export pipelines for top 5 customers
- SARIF / ATT&CK Navigator export
- Replay package generator
- Evidence WORM storage backend (S3 Object Lock + immudb option)
- ISO 27001 achieved
- SOC 2 Type II report issued

**Exit criteria.**

- Customer-validated deliverables; first customer publicly references auspex.
- $1M ARR run rate.

**Team.** + 1 product manager + 1 customer success engineer + 1 GTM hire (federal).

## Phase 5 — Multi-Agent + FedRAMP Moderate (months 15–21)

**Goal.** Concurrent agents, real engagement parallelism, FedRAMP Moderate ATO.

**Deliverables.**

- Inter-agent NATS bus production hardening
- All agents operating concurrently within an engagement
- Agent-to-agent envelope inspection
- FedRAMP Moderate ATO under one customer's package
- CMMC L3 documentation complete

**Exit criteria.**

- Federal customer running auspex under their ATO.
- $3M ARR run rate.

**Team.** + 1 compliance / ATO lead + 1 platform reliability engineer.

## Phase 6 — Enterprise Multi-Tenant + IL5 (months 21–27)

**Goal.** Multi-team customer support; IL5 enclave certification.

**Deliverables.**

- Multi-tenant control plane (per-team engagement isolation)
- SSO integration (Entra, Okta, ICAM)
- IL5 deployment posture: customer enclave certified
- Auspex Enclave Appliance SKU (turnkey hardware + software)
- Federated audit chain across team enclaves

**Exit criteria.**

- One DoD service cyber command running auspex on their IL5 enclave.
- $6M ARR run rate.

**Team.** + 1 enterprise platform engineer + 1 customer ATO support.

## Phase 7 — Post-Exploitation (Charon) + FedRAMP High (months 27–33)

**Goal.** Charon agent. T6 work. Highest-discipline phase.

**Deliverables.**

- `charon` agent with HITL+dual-control
- C2 wrappers: Sliver, Mythic, Havoc
- Cleanup verification pipeline
- Persistence cleanup tooling
- FedRAMP High path documented and pursued

**Exit criteria.**

- First red-team engagement with full kill-chain coverage end-to-end.
- $10M ARR run rate.

**Team.** + 1 senior post-ex specialist + 1 cleanup automation engineer.

## Phase 8 — Continuous Validation + Tactical Edge (months 33–42)

**Goal.** Continuous validation product line; tactical edge SKU.

**Deliverables.**

- Continuous validation engagement type (always-on, low-disruption)
- Tactical edge deployment: ruggedized form factor + small mycelium mesh
- TAK/ATAK CoT integration via mycelium
- Customer self-service engagement creation (within authorized scope)
- IL6 path documented

**Exit criteria.**

- Series A or B closed.
- $20M+ ARR.
- 3+ federal service component customers.
- Auspex referenced in DoD AI policy or NIST SP draft.

**Team.** ~25 across product, eng, GTM, compliance, customer success.

## Cross-cutting workstreams

These run continuously across phases:

### Security of auspex itself

Annual third-party pentest. Quarterly internal red-team-of-auspex (we eat our own product). Continuous SCA / SAST / DAST in CI.

### Wrapper development

Continuous addition of new wrappers based on customer demand. Quarterly burn-class table refresh. Semi-annual EDR-class profile update.

### KB freshness

Continuous mirroring infrastructure. Quarterly KB schema reviews. Annual MITRE ATT&CK ingest version update.

### Federal sales pipeline

Continuous from Phase 1 onward. Lead time from first contact to PO is 6–18 months in federal; pipeline must run constantly.

### Documentation and training

Continuous. Customer training program by Phase 4. Open ExpertDrivenDevelopment case studies by Phase 5.

## Risk-adjusted timing

Honest acknowledgment: federal sales cycles, ATO timelines, and unanticipated wrapper complexity will likely add 20–30% to each phase. Plan accordingly.

The single-largest schedule risk is **co-founder identification**. If we don't have the senior offensive operator co-founder by end of Phase 0, Phase 1 should be delayed rather than committed to without them.

## What we are not doing in this roadmap

- We are not racing to feature parity with XBOW on benchmark CTFs. That's a different game.
- We are not building a self-serve SaaS in any phase. Closed beta to authorized teams under SOW remains the model.
- We are not adding social engineering, physical security, or RF/wireless until Phase 8+ at earliest. They are different disciplines with different ROE structures.
- We are not adding "fully autonomous" engagement modes. Every consequential action remains operator-committed.

## Key decision points

| Phase | Decision |
|---|---|
| End of P0 | Co-founder onboarded? If no → pause P1 |
| Mid P2 | Wedge resonates with commercial pilots? If weak → pivot toward federal-only |
| Start of P5 | FedRAMP Moderate path: partner-sponsored vs JAB-direct? |
| End of P6 | Series A round timing |
| Mid P7 | Charon shippable? If safety posture has gaps → delay rather than ship |
| End of P8 | International expansion? UK/AUS/CAN allies first |
