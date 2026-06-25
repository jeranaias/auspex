# Open Decisions

> Living document. Each decision has an owner, deadline, and rough implication. Reviewed at phase boundaries.

## Strategic

| ID | Decision | Owner | Deadline | Implication |
|---|---|---|---|---|
| D-S-01 | Co-founder identification — senior offensive operator | Founder | End of Phase 0 | Gating; without this, defer Phase 1 |
| D-S-02 | Entity — Thornveil product line vs separate entity | Founder + counsel | End of Phase 0 | Federal positioning vs speed |
| D-S-03 | License — AGPL community core vs proprietary | Founder | Phase 1 | Trust signal vs moat |
| D-S-04 | First design partner — federal or commercial | Founder + GTM | Phase 1 | Sets initial development priorities |
| D-S-05 | Naming — keep `auspex` or rebrand | Founder | Phase 4 | Marketing decision; can defer |
| D-S-06 | Funding — bootstrap, seed, or strategic | Founder | Phase 2 | Affects pace and dilution |
| D-S-07 | Open-source scope-as-code spec timing | Founder | Phase 3 | Standards leadership vs moat |

## Architecture

| ID | Decision | Owner | Deadline | Implication |
|---|---|---|---|---|
| D-A-01 | MCP version pinning strategy | Lead engineer | Phase 0 | Tool fabric stability |
| D-A-02 | Embedding model selection (Nomic vs BGE-M3) | ML lead | Phase 1 | Retrieval quality |
| D-A-03 | Reranker selection (US-origin constraint) | ML lead | Phase 1 | Retrieval quality |
| D-A-04 | Inter-agent bus — NATS vs Redis Streams | Lead engineer | Phase 0 | Operational complexity |
| D-A-05 | Sandbox technology — Docker vs Firecracker vs gVisor | Platform eng | Phase 1 | Sandbox security guarantees |
| D-A-06 | Audit storage — S3 Object Lock vs immudb vs custom | Lead engineer | Phase 4 | Federal compliance posture |
| D-A-07 | Per-tier wrappers vs per-tool wrappers | Wrapper SDK lead | Phase 1 | Operator UX vs audit clarity |
| D-A-08 | Cross-engagement priors — opt-in default vs opt-out default | Founder + counsel | Phase 4 | Privacy posture |

## Product

| ID | Decision | Owner | Deadline | Implication |
|---|---|---|---|---|
| D-P-01 | Online vs offline policy updates mid-engagement | PM | Phase 2 | UX vs compliance posture |
| D-P-02 | Pre-authorized HITL bundles — allowed scope | PM + offensive operator | Phase 3 | Operator productivity vs governance |
| D-P-03 | AI disclosure on findings — opt-in vs default-on | PM | Phase 4 | Customer trust vs marketing flexibility |
| D-P-04 | Customer report format library — build top 5 vs partner | PM + GTM | Phase 4 | Coverage vs effort |
| D-P-05 | Continuous validation product line — separate or unified | PM | Phase 7 | Product line breadth |
| D-P-06 | Tactical edge form factor — own hardware vs partner | PM + ops | Phase 8 | Hardware revenue vs focus |

## GTM

| ID | Decision | Owner | Deadline | Implication |
|---|---|---|---|---|
| D-G-01 | Channel strategy — direct only vs SI partners | GTM | Phase 5 | Reach vs margin |
| D-G-02 | International expansion — Five Eyes timing | GTM + counsel | Phase 7 | Revenue growth vs compliance burden |
| D-G-03 | Pricing — per-seat vs per-engagement vs flat | GTM | Phase 2 | Revenue model |
| D-G-04 | Marketing posture — technical writing vs trade press | Marketing | Phase 1 | Audience efficiency |
| D-G-05 | Booth-and-conference policy | Marketing | Phase 2 | Trust signal calibration |
| D-G-06 | Open-source community management — community manager hire | Marketing | Phase 4 | Sustainability of OSS contributions |

## Compliance

| ID | Decision | Owner | Deadline | Implication |
|---|---|---|---|---|
| D-C-01 | FedRAMP path — partner-sponsored vs JAB-direct | Compliance lead | Phase 5 | Speed vs control |
| D-C-02 | CMMC posture — self-assess vs 3PAO | Compliance lead | Phase 4 | Sales eligibility |
| D-C-03 | ISO 27001 vs NIST CSF emphasis | Compliance lead | Phase 4 | Audience signaling |
| D-C-04 | Cyber liability insurance — coverage and timing | CFO + counsel | Phase 3 | Risk transfer |
| D-C-05 | Counsel — generalist + specialist mix | Founder | Phase 0 | Coverage |

## Operations

| ID | Decision | Owner | Deadline | Implication |
|---|---|---|---|---|
| D-O-01 | Customer success ratio — 1:3 vs 1:5 | COO | Phase 5 | Customer satisfaction vs cost |
| D-O-02 | 24/7 support staffing — in-house vs partner | COO | Phase 6 | Quality vs cost |
| D-O-03 | Independent advisory board — composition | Founder | Phase 3 | Governance |
| D-O-04 | Subsidiary structure — federal-only entity | Counsel + finance | Phase 6 | Cleared-personnel handling |

## Resolved (record)

Decisions that have been resolved are moved here with the resolution and rationale, for institutional memory:

| ID | Decision | Resolution | Rationale | Resolved at |
|---|---|---|---|---|
| D-R-01 | P1 eval concurrency model | Run many task-agents concurrently against one vLLM; offload the solver's blocking `requests` to a thread pool | inspect runs samples on one asyncio loop; sync calls serialized the eval to ~1 task regardless of `--max-samples`. Thread-pool offload → running 1→24, 3.9× wall. Async HTTP client deferred — thread pool is minimal-diff and keeps the SSE drain synchronous. | 2026-06-24 |
| D-R-02 | Best-of-N / tree-search for capability | Default OFF | On hard-39, BoN is capability-neutral (+53% wall); tree-search is net-negative (fewer wins, ~2× wall). Capability comes from knowledge layers (L1/L3/L4), not test-time compute. Revisit only if a knowledge-layer base shifts the tradeoff. | 2026-06-24 |
| D-R-03 | Reasoning (thinking) vs hard guided-grammar JSON | Flag-gated `--reasoning-budget`; default 0 = thinking-off + grammar | A JSON grammar enforced from token 0 forbids the leading `<think>` block, so thinking and hard-grammar are mutually exclusive per call. Triage: 36/36 unsolved are reasoning-gap (crypto/pwn/rev), and we'd run thinking off for throughput — so reasoning is the capability lever, but the hard-JSON guarantee is the federal selling point. Resolution: opt-in capability mode (soft-parse the plan after `</think>`); production default keeps the grammar guarantee. | 2026-06-24 |
