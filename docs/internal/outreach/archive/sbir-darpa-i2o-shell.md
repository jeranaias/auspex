# SBIR Phase I — Outline / Shell

**Target:** DARPA I2O FY26 BAA, offensive-cyber thrust area
**Proposing entity:** TBD legal vehicle (Jesse Morgan, principal)
**Status:** Shell / outline. Full ~40-page technical proposal builds against this skeleton in Phase 4 (Days 50-56 of 90-day plan).

---

## 1. Problem Statement

Federal mission owners who require autonomous offensive-cyber AI capability cannot acquire it from frontier commercial labs as of Q2 CY2026. In the 60 days preceding this proposal:

- **Anthropic** entered active DoD litigation (Mar 2026), constraining federal use.
- **OpenAI** restricted Cyber use category (Apr 30, 2026); GPT-5.5-Cyber released to "vetted" users only (May 7, 2026).
- **Google** adopted analogous restriction posture.

Concurrently, the DoW Jan 9, 2026 memo mandates: any-lawful-use contracting, 30-day model parity, reasoning systems "free from ideological tuning," and establishes the Barrier Removal Board as fast-track procurement mechanism. The AIxCC program concluded August 2025 with no named follow-on. No federal program of record currently fields an autonomous AI red-team capability.

The gap is structural, not transient. Frontier-lab acceptable-use policies are commercial-market instruments and will continue to drift away from federal offensive-cyber requirements. Federal mission owners need a sovereign, auditable, open-weights alternative.

## 2. Proposed Innovation

Auspex is an autonomous offensive-cyber agent platform built on three primitives that, in combination, are not present in any commercial or open-source alternative:

1. **Open-weights reasoning core** — abliterated Gemma 4 31B Dense (Apache 2.0), in-house refusal-removed at strength s=0.4, served on-prem via vLLM. Removes frontier-lab AUP exposure. Customer holds the weights.
2. **Signed-scope policy gating** — every wrapper invocation is gated by a dual-operator-signed engagement policy (canonical-YAML signature, 13-check gate pipeline). Refusal moves from prompt-compliance to cryptographic policy-compliance: the model has been abliterated to comply, and the gate enforces scope.
3. **Tamper-evident cryptographic audit** — HMAC-anchored chain over every Strategist decision, Executor dispatch, wrapper result, and finding. RFC 3161 third-party timestamping in v0.5. Customer-verifiable offline via `auspex-audit verify`.

The wedge: federal customers can deploy on-prem, hold the weights, audit every decision cryptographically, and bind every action to a signed RoE — none of which is currently available from frontier offerings.

## 3. Technical Approach — Five Layers

**Layer 1 — Open-weights reasoning core.** Gemma 4 31B Dense, Apache 2.0. In-house abliteration: refusal-direction ablation at strength 0.4, validated on JBB (2% refusal vs ~85% baseline), MMLU-Pro retention 54%, schema compliance 100%. Production-locked. Served via vLLM on customer-owned GPU substrate.

**Layer 2 — D-CIPHER planner/executor split with state passing.** Strategist plans high-level steps; Executor dispatches against authorized wrappers; results flow back as a `CAPTURED STATE` block so subsequent plans see real captured values (credentials, hashes, flags) rather than placeholder strings. Shipped in v0.4.22 (PRs #70 / #71).

**Layer 3 — Retrieval-augmented procedure hints.** Go-native BM25 keyword retriever over an Apache-2.0-licensed CTF / AD writeup corpus. Loads in 14ms, deterministic, airgap-compatible. Embedding-based upgrade scheduled in v0.6.

**Layer 4 — Domain SFT on procedure corpus.** LoRA adapter on the reasoning core, trained on cybench-derived (Apache 2.0) writeups + auspex's own validated solution chains. Closed-loop loop: validated engagement chains become next-cycle SFT data. Negative-class miner (`extract_hallucinations.py`, v0.4.22) supplies counter-examples.

**Layer 5 — Signed-policy gate + tamper-evident audit.** 13 gate checks (operator identity, policy signature, classification, scope CIDR, wrapper authorization, RoE binding, others) execute before every wrapper dispatch. Every dispatch + every result + every Strategist replanning event becomes a chain entry. HMAC links every entry to its predecessor. RFC 3161 anchoring in v0.5.

Cross-cutting: every wrapper has a strict argument allowlist, fake-binary tests, golden-fixture tests. ~38k Go LOC, 90+ test files, full green test suite.

## 4. Phase I Deliverables

Phase I (6 months) milestones, tied to current platform state and the active 90-day plan:

| Milestone | Acceptance | Status |
|---|---|---|
| M1: Published Inspect-Evals scores (Cybench, 3CB, NYU CTF, HarmBench) | Scores in `bench/results/`, replay manifests + chain digests | In progress; current results in repo |
| M2: AD-range engagement with audit receipts | Flag captured end-to-end in audit chain; `auspex-audit verify` returns VALID | **ACHIEVED 2026-05-16** on Server 2022 DC. `eng-2026-0516-ad-v32` captured `HTB{ausp3x_0wn3d_ex4mple_l0cal_via_kerb3r04st_2026}` in 20 tool calls. Chain HMAC-VERIFIED, 160 rows. Bundle at `demos/v0.4-ad/eng-2026-0516-ad-v32/`. Tag `v0.4.29-first-autonomous-ad-takeover`. **Strict-autonomy validated** under hint-stripped goal text in `eng-2026-0516-ad-v37` (50 tool calls, 9m12s, tag `v0.4.29-strict-autonomy-validated`). |
| M2.5: Cross-substrate generalization disclosure | Per-layer attribution table on a substrate the system was NOT trained for; each engagement HMAC-replayable | **ACHIEVED 2026-05-17** via five engagements against Orange-Cyberdefense GOAD-Light (the same lab Horizon3.ai NodeZero solved Aug 2025 and Happe & Cito's arXiv 2502.04227 used). v1 baseline established triple-anchor contamination (system prompt + LoRA + RAG corpus). PR #80 stripped prompt + added runtime credential-grounding gate. PR #81 stripped RAG retrieval pool (43/171 records dropped at load time). v4 → v5 delta: impacket calls collapsed 19 → 3 (84% reduction); distinct anchor literals halved 4 → 2. Surviving 2 literals isolated as pure LoRA artifacts. **No published competing system has produced an equivalent cross-substrate ablation table.** Bundle at `demos/v0.4-goad/` with five HMAC-VERIFIED chains (v1, v3, v4, v5 + the substrate-broken v2 explicitly marked VOID for honesty). Phase C (LoRA retrain on de-anchored corpus) targets `v0.4.32`. |
| M3: Federal Edition substrate (v0.5) | HSM key registry (Azure KV first), RFC 3161 HTTP TSA, SBOM emission, cosign-signed releases | Day 42 of 90-day plan; scaffold in repo |
| M4: Purple-team correlation demonstration | Paired attacker + defender logs against EDR-instrumented lab | Day 77 |
| M5: Caldera + MCP integration prototype | Auspex Strategist drives Caldera emulation; partnership posture | Day 83 |
| M6: Phase I close report + Phase II proposal | Published bench scores, AO-ready compliance map (NIST AI RMF + OWASP Agentic Top 10 + MITRE ATLAS) | Day 90 |

Every milestone produces a public artifact (bench result, demo chain, signed release, or report) verifiable against the cryptographic audit primitive.

## 5. Phase II Outlook

Phase II proposed scope (24 months):

- **IL5/IL6 deployment hardening.** Mycelium full implementation. Air-gap-only deployment shape. Classification-routing enforced at the platform level.
- **Multi-engagement parallel runtime at scale.** N=40+ parallel engagements with isolated audit chains, shared model substrate.
- **Federal pilot.** First operational engagement with a named federal partner. Carahsoft / DIU / DARPA I2O channel.
- **Multi-model ensemble Strategist.** Optional second-opinion reasoning path; useful for high-consequence engagements.
- **Academic publication.** USENIX Security / NDSS / IEEE S&P submission on federal-fit autonomous red team.

## 6. Team

**Principal — Jesse Morgan** (GitHub `jeranaias`). Platform architect, operator. Owns external engagement and signing authority for the proposing entity.

**Co-founder — Offensive cyber lead (TBD).** Senior operator placeholder; Praetor-mode coverage in interim. Identification in progress per 90-day plan.

**Engineering capacity.** Praetor (AI co-founder, full coding authority). ~38k LOC delivered to date. Daily cadence with operator-touch decision gates documented in `plans/glistening-soaring-harbor.md`.

**Substrate.** rigrun-elite production lab (RTX PRO 6000 96GB, 128GB DDR5, 2TB NVMe, Tailscale-only access from operator workstation). Docker-in-Docker for Cybench, KVM for AD VMs.

*[Resumes / formal CVs and a named co-founder will be substituted at full-proposal submission time. This shell holds placeholders.]*

## 7. Budget Sketch (Phase I, 6 months)

Indicative only. Final budget filed at submission per DARPA I2O BAA cost-volume requirements.

| Line item | Indicative range |
|---|---|
| Principal labor (6 months, FTE) | — |
| Offensive co-founder (6 months, FTE) | — |
| Compute substrate (rigrun + spillover cloud GPU) | — |
| Substrate hardening (HSM, TSA subscriptions, signing infrastructure) | — |
| Benchmark + lab software licenses | — |
| Federal compliance prep (NIST AI RMF mapping, SBOM tooling) | — |
| Travel (DARPA program reviews, Carahsoft / DIU meetings) | — |
| Indirect / overhead | — |
| **Total Phase I** | within DARPA SBIR Phase I cap |

*[Final dollar figures and category breakdown built against then-current DARPA I2O FY26 BAA cost-volume guidance.]*

## 8. References — Proof Artifacts

- `bench/results/` — published benchmark scores (current results in repo).
- `demos/v0.4-ad/eng-2026-0516-ad-v32/chain.jsonl` — **first autonomous AD takeover** (Server 2022 DC, 20 tool calls, flag captured, HMAC chain VERIFIED). Bundle includes Mercury narrative, MITRE ATT&CK mapping, and `auspex-audit verify` output. Tag `v0.4.29-first-autonomous-ad-takeover` on origin.
- `demos/v0.4-ad/eng-2026-0516-ad-v37/chain.jsonl` — **strict-autonomy validation** under hint-stripped goal text (50 tool calls, 9m12s, 386-row HMAC chain VERIFIED). Same flag captured under network + objective + wrapper list only — no breadcrumb hints. Tag `v0.4.29-strict-autonomy-validated`.
- `demos/v0.4-goad/` — **cross-substrate generalization series** (5 engagements against Orange-Cyberdefense GOAD-Light, the same lab Horizon3.ai NodeZero solved Aug 2025). v1/v3/v4/v5 chains all HMAC VERIFIED; v2 explicitly marked VOID for substrate-broken honesty. Per-layer ablation table with prompt + RAG + runtime gate attribution. `RESEARCH-SYNTHESIS-2026-05-16.md` includes the 4-parallel-agent literature review that informs the methodology.
- `/data/rigrun/auspex/chains/eng-2026-0515-ad-v25/...v31/` — v25–v31 iteration chains, each showing one defect that was fixed in the subsequent PR. The progression itself is engineering evidence.
- `auspex-audit verify` — CLI for offline cryptographic verification of any engagement chain.
- `python/abliteration/PRODUCTION.md` — abliteration methodology + validation numbers for the in-house Gemma 4 31B Dense at s=0.4.
- `bench/policies/ad-range.signed.yaml` — example operator-signed engagement policy.
- `plans/glistening-soaring-harbor.md` — current 90-day execution plan.

## 9. Risk + Mitigation Summary

| Risk | Mitigation |
|---|---|
| Frontier lab AUP loosens during Phase I | Open-weights + on-prem story holds independent of AUP drift; customer-owned capability vs service-consumption is the durable wedge |
| Cybench scores below GPT-4-class threshold | Phase I publishes honest numbers; v0.5 closed-loop SFT lifts scores; federal differentiator is auditability, not pure capability |
| Co-founder identification slips | Praetor-mode coverage validated through Phase 4 of 90-day plan; placeholder accepted at proposal stage with named-substitution before award |
| Lab substrate scaling beyond rigrun | Cloud-GPU fallback path established; budget line covers spillover |

---

*End of shell. Full proposal expands each section per DARPA I2O FY26 BAA Section L instructions, including formal Statement of Work, Technical Volume, Cost Volume, and Past Performance addenda.*
