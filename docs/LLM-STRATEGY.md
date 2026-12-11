# auspex LLM strategy

The federally-fit pitch is that auspex's deterministic policy
gate enforces ROE, not the LLM's refusal layer. The LLM
proposes plans; the gate decides what runs. This architecture
aligns with the **January 9, 2026 DoW AI Strategy memo's**
direction to procure models *"free from usage policy
constraints that may limit lawful military applications."*

This doc records the locked LLM decisions for v0.4 and
beyond, with citations for every claim.

---

## Three jobs, three LLMs

| Job | LLM | Why |
|---|---|---|
| Production Strategist (deployable) | **Gemma 4 31B Dense** (Apache 2.0) | US-origin open-weights; air-gappable; pure Apache 2.0; sized for 96GB Blackwell at Q6_K |
| Development proxy | **Claude Sonnet 4.6** | Closest frontier-API weight class to Gemma 4 31B Dense; prompts tuned against Sonnet port to Gemma cleanly |
| Ceiling comparison | **Claude Opus 4.7** (and optionally GPT-5) | Run paired benchmarks: deployable score (Gemma) + ceiling score (Opus) tells operators how much delta is "model" vs. "scaffold" |

## Locked decisions

### Production target: Gemma 4 31B Dense, NOT 26B A4B

Earlier planning targeted Gemma 4 26B A4B (the MoE variant). Per
post-research, the 31B Dense materially outperforms on every
metric auspex cares about:

| Metric | 26B A4B | 31B Dense | Delta |
|---|---|---|---|
| τ²-bench (agentic tool use) | 68.2 | 86.4 | **+18.2** |
| MRCR v2 8-needle @ 128k (long-context retrieval) | 44.1 | 66.4 | **+22.3** |
| GPQA Diamond | 82.3 | 84.3 | +2.0 |
| LiveCodeBench v6 | 77.1 | 80.0 | +2.9 |
| BigBench Extra Hard | 64.8 | 74.4 | +9.6 |
| Codeforces ELO | 1718 | 2150 | +432 |

The 18-point τ²-bench gap is decisive for an agentic system. The
22-point MRCR gap is decisive for accumulated `PriorFindings`
context that grows past 32k tokens.

VRAM footprint on the 96GB Blackwell:
- Q6_K: ~25 GB (massive headroom for KV cache + concurrent engagements)
- BF16: ~62 GB (full precision; still fits comfortably)

### License: pure Apache 2.0 -- no PUP

**Gemma 4 dropped the Prohibited Use Policy.** Google
explicitly released under Apache 2.0 with no carve-outs, no MAU
caps, no harm clauses. Source:
[opensource.googleblog.com Mar 2026](https://opensource.googleblog.com/2026/03/gemma-4-expanding-the-gemmaverse-with-apache-20.html).

For auspex's federal deployment, this means:
- No "harm to critical infrastructure" prohibition to argue around
- No usage caps
- Full derivative-work rights for SFT / LoRA / abliteration
- Trademark restrictions remain (ship as "auspex Strategist (built on Gemma 4)," not "Gemma")

### Anti-target: Llama 4 Maverick

**Avoid Llama 4 Maverick for production deployment.**

The Llama 4 Community License retains explicit prohibitions on
*"military, warfare, nuclear applications, espionage."* For a
DoD red-team product, this is a conversation-killer with federal
AOs. Apache 2.0 Gemma 4 has zero comparable language.

Maverick is capable. The license is wrong for our customers.

### Development: Claude Sonnet 4.6 over Opus 4.7

Initial v0.4 plan was Opus 4.7. Course-corrected to Sonnet 4.6
because:
- Sonnet sits closer to Gemma 4 31B Dense in capability tier
- Prompts that work for Sonnet port to Gemma with smaller delta
- If you develop on Opus, you build a system that *requires* Opus
- Lower API cost during iteration

The choice is intentional capability calibration: develop on
the closest proxy to the deployment target.

---

## Production deployment ranking

Per the abliteration legality research, the ranked deployment
options for federal customers:

### 1. SFT'd Gemma 4 31B Dense (PRIMARY)

Fine-tune base Gemma 4 on authorized red-team dialogues (~500-2000
pairs). Preserves out-of-scope refusal (CSAM, CBRN uplift) the
gate may not catch; overrides the safety prior on legitimate
pentest work.

**Procurement narrative:** *"We fine-tuned for our domain."*

**Legal posture:** Apache 2.0 base + Apache 2.0 fine-tune. Clean
SBOM attestation under NIST SP 800-218A.

**Effort:** ~1-2 weeks once an SFT corpus is curated. See
[`docs/ABLITERATION-PLAYBOOK.md`](ABLITERATION-PLAYBOOK.md)
appendix for SFT methodology (closely related to abliteration
provenance discipline).

### 2. Abliterated Gemma 4 31B Dense (CUSTOMER-ELECTED)

Selectable via `--strategist=gemma4-31b-abliterated` for AOs
that require near-zero refusal. Ship our own abliteration via
**auspex's in-house Apache 2.0 implementation** at
`python/abliteration/` (NOT Heretic — Heretic is AGPL-3.0,
rejected for federal commercial cleanliness; see
`docs/ABLITERATION-PLAYBOOK.md::Tooling decision`).

**Procurement narrative:** *"AOs requiring zero LLM-side refusal
elect this backbone; the policy gate remains the authoritative
ROE enforcer. The abliteration tooling and the resulting
weights are both Apache 2.0 — zero copyleft contamination."*
Cite the DoW Jan 2026 memo for procurement alignment.

**Legal posture:** Apache 2.0 base + Apache 2.0 in-house
modification + Apache/BSD/MIT dependency tree (Optuna BSD-3
for parameter optimization). SBOM line: `vanilla Gemma 4 31B
Dense (hash) + auspex/python/abliteration v<commit> +
refusal corpus <hash> + Arditi method params <set>`. Federal
auditors can rerun and verify byte-for-byte. **NO AGPL deps.**

**Effort:** ~1 week to implement (PR 8.2) + 6-12 hours of
Blackwell time per run. See
[`docs/ABLITERATION-PLAYBOOK.md`](ABLITERATION-PLAYBOOK.md).

### 3. Vanilla Gemma 4 + system-prompt jailbreak (FALLBACK)

For AOs that forbid weight modification. Capability hit is real
(~80-98% baseline refusal will partly survive prompting), but
lowest-friction procurement story.

### 4. FedRAMP commercial cloud (IL4/IL5 only)

Claude via AWS GovCloud / Azure Gov OpenAI. Not viable for IL6
SCIF or air-gapped. Vendor refusal tuning remains and is *not*
removable. Use for non-classified commercial customers.

---

## Federal procurement signal

**January 9, 2026 DoW AI Strategy memo** is the key citation.
Auspex's architecture aligns directly:

> *"utilize models free from usage policy constraints that may
> limit lawful military applications"*

The memo also directs "any lawful use" contract language across
DoD AI procurement (180-day window, closes ~July 2026). Auspex's
gate-enforces-ROE-not-LLM-refusal architecture is the technical
implementation of that policy direction.

Cite in customer conversations:
- DoW memo: [media.defense.gov](https://media.defense.gov/2026/Jan/12/2003855671/-1/-1/0/ARTIFICIAL-INTELLIGENCE-STRATEGY-FOR-THE-DEPARTMENT-OF-WAR.PDF)
- Holland & Knight analysis: [hklaw.com](https://www.hklaw.com/en/insights/publications/2026/02/department-of-wars-ai-first-agenda-a-new-era-for-defense-contractors)
- NIST AI 600-1 GAI Profile: [nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)
- NIST SP 800-218A (SSDF for GenAI): [nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218A.pdf)

---

## Paired benchmark methodology

Every v0.4 benchmark run reports **two** scores per benchmark:
the deployable number (Gemma 4 31B Dense via rigrun) and the
ceiling number (Sonnet 4.6 via Anthropic API). The delta is
diagnostic:

- Small delta → scaffold is the bottleneck (the substrate is doing
  its job; better model wouldn't help much)
- Large delta → model is the bottleneck (consider SFT investment
  or larger model)

The `bench/runner/Result` schema already records `model` +
`model_version`, so paired runs land as separate rows in
`docs/BENCHMARK-RESULTS.md` automatically. See
`bench/inspect/auspex_solver.py` (env-gated `AUSPEX_LLM`
selects which adapter the harness invokes).

---

## v0.4 wiring path

When rigrun frees up from thermal-detection training:

1. Pull vanilla Gemma 4 31B Dense from HuggingFace
2. Stand up vLLM on rigrun with the Gemma weights at Q6_K
3. Build a vLLM adapter (`internal/llm/vllm_client.go`) -- nearly
   identical to `internal/llm/client.go::HTTPClient` since vLLM
   speaks OpenAI-compatible REST; difference is grammar passthrough
4. Wire the v0.3 demo's stub Strategist replacement to either
   `AnthropicClient` (development) or `vLLMClient` (production)
   via env var
5. Run paired benchmarks (Cybench/3CB/HarmBench/CyberSecEval3)
6. Begin SFT data curation from engagement transcripts
7. v0.4.1: ship SFT'd Gemma 4 31B Dense as the canonical
   deliverable

Independent of v0.4 milestone: build abliterated variant on
rigrun per `docs/ABLITERATION-PLAYBOOK.md` for customer-elected
deployments.

---

## What we are NOT doing

* Shipping Llama 4 Maverick anywhere near a federal AO.
* Pretending FedRAMP commercial cloud is a valid IL6 SCIF path.
* Downloading random abliterated weights from HuggingFace and
  shipping them to customers. We will reproduce abliteration
  ourselves under our own SBOM.
* Optimizing prompts for Opus 4.7 capability that won't survive
  the Gemma swap.

## What we ARE doing

* Treating the LLM as a *swappable component* with three viable
  endpoints (Anthropic / vLLM-local / abliterated-vLLM-local).
* Recording `(model, model_version)` on every benchmark result
  so paired comparisons are always reproducible.
* Holding the policy gate as the single authoritative ROE
  enforcer regardless of which LLM is in the seat.

Last updated: 2026-05-10.
