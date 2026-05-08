# 05 — Mycelium Integration

> The federal sales unlock. Distributed local-first inference for engagements where data cannot leave the enclave.

## Why this matters

Every competitor in the AI red team space relies on cloud LLM inference. They will tell federal customers "we support on-prem deployment" — and the fine print reveals that the *control plane* runs on-prem but the *inference* still calls out. That is a non-starter for IL5+ environments and an open question for many CUI-bearing UNCLASS environments.

Auspex inverts this. The default is local-first. Cloud inference is opt-in per engagement, gated by `ClassificationGateCheck`. For IL5 engagements, cloud inference is architecturally unreachable.

mycelium is the substrate that makes this work without sacrificing capability.

## What mycelium provides

- **Distributed MoE coordinator** with worker pool (Gemma-4-class models, with the patent-pending per-expert routing)
- **mTLS on the worker channel** (Day 28a)
- **mDNS auto-discovery** (Day 28b)
- **OpenAI-compatible HTTP service** (Day 27a) — Auspex talks to it as if it's any other OpenAI-compat backend
- **Tray AI menu + wizard** (Day 27b/c) — user-mode operator integration
- **Operator UI** (Day 27b)
- **TAK / ATAK CoT bridge** (Day 19) — relevant for tactical-edge auspex deployments
- **Pre-flight tray + dead-man switch** (Day 17/18)
- **Mission knowledge base** (Day 21) — drop docs in folder, AI knows about them
- **6-worker RTX 6000 orchestration validated** (Day 25)
- **Real Gemma-4-26B per-expert loader** (Day 24)
- **8.82 tok/s on real SOF tactical prompts at 6.5x speedup** (Day 26.7)

This is production-shaped, federally-relevant, and exactly what auspex needs.

## Auspex → mycelium integration shape

Three integration points:

### 1. OpenAI-compatible inference

Auspex speaks OpenAI-format requests. mycelium exposes OpenAI-compat at `/v1/chat/completions` and `/v1/embeddings`. The integration is "set base URL and go."

rigrun (auspex's classification-aware router) selects mycelium for engagements where `permissible_inference_tiers` includes `tier_a_local`.

```python
# In rigrun routing config
routes:
  - match:
      engagement_classification: [SECRET, TS, TS_SCI]
    backend: mycelium
    backend_url: https://mycelium-coordinator.enclave.local:8443
    require: [data_must_stay_local]
  - match:
      engagement_classification: [CONTROLLED_UNCLASSIFIED]
      data_must_stay_local: true
    backend: mycelium
    backend_url: https://mycelium-coordinator.enclave.local:8443
  - match:
      engagement_classification: [CONTROLLED_UNCLASSIFIED]
      data_must_stay_local: false
    backend: dedicated_cloud
    backend_url: https://anthropic-gov.example/v1
  - match:
      engagement_classification: [UNCLASS]
    backend: shared_cloud
    backend_url: https://api.anthropic.com/v1
```

### 2. Engagement-bounded mission knowledge base

mycelium's mission KB feature ("drop intel docs in a folder, AI knows about them") fits auspex's per-engagement memory model. Each engagement has a folder under `engagements/<id>/kb/` containing:

- The compiled `engagement.signet.yaml`
- The customer-specific OSINT priors (auth network ranges, known tech stack)
- ATT&CK relevance subset (techniques relevant to the customer's stack)
- Prior engagement findings (when authorized for cross-engagement use)
- Customer-provided architecture diagrams, network maps (when shared)

mycelium ingests, indexes, and serves this KB to the engagement's agents. Per-engagement isolation is enforced by both signet (`ClassificationGateCheck` on retrieval) and mycelium's per-folder scoping.

### 3. Worker pool sharing across engagements

A federal customer running multiple concurrent engagements shares one mycelium cluster across them. Per-engagement isolation is logical (separate inference contexts, no shared retrieval cache, separate HMAC keys for KB indexing) rather than physical (separate clusters). This is acceptable for engagements at the same classification.

For engagements at different classifications running on the same mycelium cluster, the policy is:

- Same classification → shared cluster OK, logical isolation
- Different classifications → physically separate clusters required

This reflects standard practice for federal multi-tenancy.

## Capability matrix

What mycelium-served Gemma-4-26B can vs cannot do well for offensive workflows:

| Workload | Cloud Claude/GPT-4 | Mycelium Gemma-4-26B | Notes |
|---|---|---|---|
| Strategist plan generation | Excellent | Good | Plans are structured; small-model OK |
| Recon analysis (asset triage) | Excellent | Good | Routine pattern recognition |
| Vuln correlation (CVE→asset) | Excellent | Good | Mostly retrieval-augmented |
| Web app reasoning (OWASP) | Excellent | OK | Frontier helps with novel chains |
| AD attack chaining | Excellent | OK | Frontier helps with multi-step planning |
| Post-ex reasoning | Excellent | OK | Higher stakes; HITL rate-limits this anyway |
| Report drafting (Scribe) | Excellent | Good | Templates do most of the structural lift |
| OPSEC review (Sentinel) | Excellent | OK | Latency-sensitive; small model is fine |

For higher-stakes reasoning (Post-Ex, complex chained AD attacks, novel web app analysis), the operator can opt to route those specific calls to dedicated cloud (with a higher classification check) — provided the engagement permits it.

## Latency expectations

mycelium's reported throughput at 6 workers: 8.82 tok/s on real SOF tactical prompts. For auspex workloads:

- **Strategist plans:** ~5K tokens output, ~570s = ~10 minutes. Acceptable for engagement-start.
- **Recon analysis:** ~2K tokens, ~230s = 4 minutes per analysis pass. Acceptable.
- **Per-finding writeup:** ~1K tokens, ~115s = 2 minutes. Acceptable for batch reporting.
- **OPSEC review:** ~500 tokens, ~60s = 1 minute. Marginal for inline gating; we may run Sentinel checks against a smaller distilled model with higher throughput.

Throughput optimization roadmap (mycelium-side, mycelium team owns):

- Batched inference for parallel agent calls (multi-agent benefits significantly)
- Speculative decoding for routine outputs
- Distill smaller models for Sentinel and ScopeDriftCheck inline use

## Failure modes and degraded operation

| Failure | Effect on auspex | Recovery |
|---|---|---|
| mycelium coordinator down | Engagement pauses | Fallback to backup coordinator if configured; otherwise wait |
| Worker pool degraded | Reduced throughput | Continue with reduced concurrency |
| KB ingestion lag | New evidence not yet retrievable | Engagement continues with prior KB state; new evidence available next ingest cycle |
| Classification gate refuses all routes | Engagement blocks inference | Operator reviews engagement config; may extend permissible tiers |

The engagement state machine treats inference unavailability the same as tool fabric unavailability — engagement enters `paused`, ops decide.

## Local-first by default — the operational implications

| Customer environment | Inference posture |
|---|---|
| IL5 / classified enclave | Local mycelium only; cloud architecturally unreachable |
| CUI / DFARS-bound commercial | Local mycelium primary; dedicated cloud (Anthropic Gov / OAI Azure Government) opt-in per engagement |
| UNCLASS commercial with privacy concerns | Customer choice per engagement |
| Public bug bounty / R&D | Cloud default; local optional for cost |

This matrix is a sales artifact as much as an architecture decision. Customers self-select their tier based on their environment.

## Hardware sizing for federal customer enclave deployments

Reference deployment for a 4–6 concurrent engagement customer:

- 1 coordinator VM (8 vCPU, 32 GB RAM)
- 6 worker nodes, each: 1× RTX 6000 Pro Blackwell (96GB) or 2× RTX 5090 (32GB)
- 1 storage node (NVMe RAID, 4–8 TB)
- 1× control plane VM
- Internal network: 10 GbE minimum, 25 GbE preferred for KB ingestion bursts

CapEx range for a 6-worker turnkey pod: $80K–$140K depending on GPU mix. We bundle this as the "auspex enclave appliance" SKU. See [12-GTM.md](12-GTM.md).

## Mycelium's distributed MoE patent angle

Mycelium's patent-pending distributed MoE per-expert routing (THRN-2026-022) is directly relevant to auspex's economics. Per-expert routing means the customer enclave loads only the experts needed for offensive workloads — not the full Gemma-4-26B. This compresses the GPU footprint per worker by 30–60% depending on expert mix.

For auspex, the relevant experts are:

- Code reasoning (for tool output analysis, exploit reasoning)
- Networking / protocols (for protocol-level reasoning, packet analysis)
- Structured output / schemas (for tool call generation)
- Long-context retrieval (for KB consultation)

Experts not loaded: language, art, music, general world knowledge (where retrievable from KB).

This is an auspex-mycelium joint product feature: the mycelium worker config for an auspex engagement is opinionated to maximize expert relevance. Mycelium ships the routing; auspex ships the auspex-tuned expert manifest.

## Cross-link to ExpertDrivenDevelopment

ExpertDrivenDevelopment (Jesse's open-source DoW training material) frames AI-assisted development for federal personnel. Auspex's mycelium integration is one of the canonical case studies: how to deploy AI in classified environments without classified data ever crossing a network boundary.

We commit to documenting auspex-on-mycelium as an EDD case study with appropriate redactions. This serves three purposes:

1. Marketing — federal CIOs/CISOs read EDD; case study is qualified lead generation.
2. Training — DoW personnel evaluating auspex come pre-educated on the architecture.
3. Goodwill — open documentation reinforces the "we are not selling a black box" message.

## Roadmap interactions

| Phase | Mycelium dependency |
|---|---|
| Phase 0 (Foundation) | mycelium @ current state (Day 28+) sufficient |
| Phase 1 (Recon agent) | + per-engagement KB ingestion ergonomics |
| Phase 4 (Reporting) | + sustained throughput >25 tok/s for batch report generation |
| Phase 5 (Multi-agent) | + concurrent inference contexts with logical isolation |
| Phase 6 (Enterprise) | + multi-tenant cluster management + per-engagement HMAC-keyed KB indexes |
| Phase 8 (GA) | + auspex-tuned expert manifest for per-engagement worker provisioning |

mycelium roadmap and auspex roadmap are coupled. We coordinate.

## Open questions

- **Embedding model for engagement KB.** mycelium's current embedding choice vs auspex's needs (high-quality retrieval over noisy tool output). Recommendation: spike with Nomic embed or BGE-M3 against a representative engagement corpus; pick based on retrieval quality + classification posture.
- **Model agility.** mycelium is currently Gemma-4-centric. Auspex may benefit from Llama-4 derivatives for some workloads. Recommendation: mycelium's worker abstraction already supports this; we coordinate model additions.
- **Distill plan.** Some auspex workloads (Sentinel, inline ScopeDriftCheck) want a 3B-class distilled model with sub-second latency. Recommendation: joint mycelium+auspex distill effort, US-origin teacher (no Qwen).
