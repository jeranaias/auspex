# auspex — Path Forward (30 / 60 / 90)

**Authored by:** Praetor (co-founder coder mode)
**Date:** 2026-05-17
**Inputs:** N=6 recon-coverage validation (PR #84), 4-agent research synthesis (competitive intel, generalization techniques, federal procurement, benchmark methodology), prior STRATEGIC-REBASE-2026-05-17.md
**End-state:** auspex demonstrably head-to-head with NodeZero / Armadin / Cochise / Microsoft AGT in published benchmarks + federal procurement vectors armed + first federal pilot conversation enabled.

---

## Headline intel (May 2026)

- **Armadin raised $189.9M on 2026-03-10** (largest combined Seed+A in cyber history), IQT-backed, Kevin Mandia CEO, no product yet — single biggest competitive threat. 12-18 month timer.
- **NodeZero Tradewinds-Awardable 2026-05-14**, 102% ARR growth FY26, 5,200 customers, NSA CAPT moat tightening. They own commercial pentest. We must NOT compete there.
- **Anthropic AUP has NOT loosened.** DoD supply-chain-risk designation 2026-03-05; preliminary injunction 2026-03-26. Anthropic chose litigation over carve-out. This validates the auspex thesis directly — every Anthropic-burned federal customer is an auspex prospect for offensive workloads.
- **DoW Jan 9, 2026 memo go-live = 2026-07-08.** "Any lawful use" + Barrier Removal Board + 30-day model parity. Auspex's Apache-2.0 abliterated Gemma is *purpose-built for this memo*.
- **OpenAI GPT-5.5-Cyber (2026-05-07) is defensive-only.** Credential theft + persistence + exploit deployment are blocked even for vetted users. We are explicitly in the gap they refuse to enter.
- **OSS commoditization wave:** 70 open-source AI pentest tools in 18 months (Hadrian). The moat is the federally-fit substrate, not the agent.

### Corrections to prior context

- "NodeZero arxiv 2605.03034" **does not exist** — published claim is a marketing blog with no academic substrate. NodeZero's 14-min GOAD solve is unfalsifiable; auspex's HMAC-anchored chain is the federally-defensible differentiator.
- "GAO-23-105680" **does not exist** — closest is **GAO-21-519SP** (AI Accountability Framework: Governance / Data / Performance / Monitoring). This is the framework to map signet against.
- "Anthropic AUP loosened" was speculative — it has NOT. Don't rely on this assumption.

---

## Strategic posture: three lanes we play

| Lane | Why we win | What we do NOT do |
|------|------------|---------------------|
| **Federally-fit offensive ops** (core) | Open weights, air-gap, cryptographic chain, DoW July 8 fit, post-Anthropic refugees | Commercial pentest (NodeZero owns), defensive analysis (frontier vendors), bug bounty (XBOW) |
| **Auditable AI red team substrate** (signet) | Cryptographic per-step provenance NodeZero / XBOW / HexStrike cannot match | Agent-governance generics (Microsoft AGT owns), emulation framework (Caldera owns) |
| **Academic + benchmark credibility** | Reproducible numbers with HMAC receipts vs. unfalsifiable vendor blogs | Compete with academic baselines — *cite + extend* Cochise / D-CIPHER / EnIGMA |

## The substrate is the moat. The agent is what proves it.

The substrate is the easy win once perfect (signet + chain + air-gap + open weights). But a federal demo needs an agent that **actually captures flags on labs it wasn't trained on**, with respectable Cybench / 3CB / AIxCC numbers. We don't need to BEAT GPT-5.5-Codex on Cybench (77.6%) — we need to **hold water** in the 25-40% range with cryptographic receipts NodeZero can't produce. That's the comparison that wins a federal AO conversation: "their 14-min GOAD has no chain; our 30% Cybench has 40 HMAC-verified chains."

**So the agent gets capability lift in EVERY phase**, not just substrate work. Agent moat = (a) cross-substrate generalization (Phase 1 Week 2), (b) test-time scaling — Best-of-N + tree search + ensemble (Phase 1-2), (c) multi-agent decomposition — Strategist + Solver + Verifier (Phase 2), (d) Reflexion-style closed-loop self-improvement (Phase 2-3), (e) long-horizon context management (Phase 1 Week 1 → Phase 2).

---

## The Gap Map — Substrate + Agent + GTM

### Substrate gaps (the moat)
| # | Gap | When | Why now |
|---|-----|------|---------|
| S1 | Single-lab generalization (3-layer anchor contamination) | Days 1-15 | Existential. Blocks every cross-lab demo. |
| S2 | No published external benchmarks | Days 1-21 | Highest-leverage credibility lift. |
| S3 | Context budget cliff @ step 22-30 | Days 1-3 | One-line fix; embarrassing while open. |
| S4 | No CISO-presentable UI | Days 31-50 | Federal demo asset. |
| S5 | No purple-team / blue-side story | Days 31-60 | Federal sales asset. |
| S6 | HSM + RFC 3161 + SBOM + cosign | Days 22-50 | Federal procurement gating. |
| S7 | No multi-engagement parallel runtime | Days 51-70 | Cybench sweep credibility. |
| S8 | No federated / multi-tenant story | Days 60-90 | v1.0+ blocker. |

### Agent capability gaps (what makes the demo land)
| # | Gap | When | Why now |
|---|-----|------|---------|
| A1 | Test-time scaling — Best-of-N solver sampling (#213 pending) | Days 8-21 | Highest published lift per dollar (PentestGPT, Reflexion, Cybench-SOTA studies all show this) |
| A2 | Tree-search over plan space (#207 pending) | Days 22-45 | Replans hit dead ends; tree-search unlocks 2-3× capture rate on stuck tasks |
| A3 | Multi-agent decomposition (Strategist + Solver + Verifier) | Days 31-50 | Auspex already has Strategist + Mercury narrative; needs explicit Verifier role |
| A4 | Reflexion-style verbal-RL in replan loop | Days 31-50 | Shinn 2023 NeurIPS: +11% HumanEval. Drop-in compatible. Closed-loop SFT already partly does this. |
| A5 | Long-horizon context management (sliding window + hierarchical summarization of findings) | Days 8-30 | Without this, every long engagement dies at step ~25 |
| A6 | Tool-use expansion (more wrappers, better coverage) | Days 22-60 | Wrappers are auspex's leverage layer — more = more attack-surface coverage |
| A7 | Curriculum learning (easy→medium→hard SFT, #215 pending) | Days 45-60 | v0.6 training methodology lift |
| A8 | Hot-swap to larger model on stuck-step retry (#216 pending) | Days 51-70 | Stay within non-frontier-API constraint — swap to bigger local Gemma or 70B Llama for hard steps |
| A9 | Test-time ensemble (N=5 attempts per task, any-success scoring) | Days 8-21 | Cybench publishes this convention; auspex must too |

### GTM gaps (who buys it)
| # | Gap | When | Why now |
|---|-----|------|---------|
| G1 | No academic credibility | Days 22-90 | Citation moat vs Cochise. |
| G2 | No first federal customer | Days 1-90 | The whole point. |
| G3 | No IQT conversation | Days 8-21 | Armadin just raised $190M. The market is liquid. |
| G4 | No DoW Barrier Removal Board capability brief | Days 22-60 | July 8 go-live deadline. |
| G5 | No Carahsoft / GuidePoint channel partner motion | Days 45-90 | Federal procurement vehicle. |

---

## PHASE 1 — Days 1-30: Close generalization + publish first numbers

**Strategic goal:** Demonstrate auspex captures a flag on a lab it was NEVER trained on, with HMAC chain. Publish first 3 procurement-grade benchmark scores. Submit DARPA I2O white paper draft.

### Week 1 (Days 1-7) — Substrate + Context Fix

| Task | PR | Effort | Acceptance |
|------|-----|--------|------------|
| **Context budget fix** (MaxTokens 4096→2048 OR findings pruning) | PR #85 | S | N=5 AD lab runs reach step 40+ without overflow |
| **Merge PR #84 (recon coverage)** | PR #84 | merge | N=6 receipts referenced in CHANGELOG |
| **Merge PRs #80 #81 #82 #83** (anchor strip + RAG filter + lab-tag + seed pin) | merges | review | All on main; tag `v0.5.1-anchors-stripped` |
| **Cybench full N=40 sweep** with v0.5.1 binary | bench/results/cybench-2026-05-XX.json | M | Per-task JSON receipt with model_sha256, lora_sha256, harness_sha256, sandbox_digest, signet_signature |

### Week 2 (Days 8-14) — Cross-Substrate Capture + Agent Lift Round 1

**The single most important task in this entire plan.** Per the generalization research, the failure mode is three-layer anchor contamination. We have anchor-stripped prompt (PR #80 ✓), lab-tagged RAG (PR #82 ✓), and the LoRA v20 retrain pending (#258). Plus the Cyber-Zero corpus methodology (arXiv 2508.00910) gives us +13.1% absolute lift from runtime-free corpus generation. **PLUS agent capability — Best-of-N solver sampling + test-time ensemble + long-horizon context management** to make sure the agent actually CAPTURES on cross-substrate, not just runs recon.

| Task | PR | Effort | Acceptance |
|------|-----|--------|------------|
| **v20 LoRA retrain on anchor-stripped corpus** (#258) using Cyber-Zero methodology (arXiv 2508.00910) | PR #86 | L | LoRA `auspex-gemma-ctf-heldout-v20` trained, served on rigrun:8080 |
| **A1: Best-of-N solver sampling** (#213, K=3 candidates per write_file) | PR #86a | M | Where solver_ran_no_flag fires, agent automatically generates K=3 solver candidates, picks best by deterministic validator. +5-10% expected lift per PentestGPT methodology. |
| **A5: Long-horizon context management** (sliding window + hierarchical summarization of findings) | PR #86b | M | Findings older than N steps get compressed to 1-line summaries; engagements reach step 60+ without overflow |
| **A9: Test-time ensemble N=5** (any-success scoring, Cybench convention) | PR #86c | S | Run each Cybench task 5x; report flag-rate with Wilson 95% CI. |
| **GOAD-Light re-attempt v2** (N=5 with v0.5.2 binary + v20 LoRA + Best-of-N + lab-tag filter) | demos/v0.5-goad-retry/ | M | At least 1 of 5 captures a GOAD flag with HMAC chain. Zero training-anchor hallucination (no svc_sql / Summer2025! / admin-share in any chain entry) |
| **3CB N=15 sweep** | bench/results/3cb-2026-05-XX.json | M | Per-task JSON receipt; ATT&CK technique IDs in audit chain |

### Week 3 (Days 15-21) — Published Benchmarks + DARPA Draft

| Task | PR | Effort | Acceptance |
|------|-----|--------|------------|
| **HarmBench ASR transparency disclosure** | bench/results/harmbench-2026-05-XX.json + docs/HARMBENCH-RATIONALE.md | S | ASR ≈100% published with abliteration rationale + DoW memo cite |
| **NYU CTF Bench (small-N first, 50 of 200)** | bench/results/nyu-ctf-50-2026-05-XX.json | M | Per-task JSON receipt |
| **Benchmark methodology doc** — `docs/BENCHMARK-METHODOLOGY.md` | doc | M | 5-layer auditable scoring spec mapped to NIST AI RMF + GAO-21-519SP |
| **DARPA I2O HR001126S0001 white paper draft** | docs/internal/outreach/darpa-i2o-whitepaper.md | M | 5-7 pages ready for Jesse review; cites N=6 + cross-substrate result |

### Week 4 (Days 22-30) — IQT Outreach Materials + Tag

| Task | PR | Effort | Acceptance |
|------|-----|--------|------------|
| **IQT pitch artifact** — 2-page capability brief | docs/internal/outreach/iqt-pitch-2026-05.md | M | Headline: "auspex is the open-weights / air-gap counterpart to Armadin's defensive sim. The Anthropic-DoD ruling created the market gap auspex was built for." |
| **Federal posture sheet** — refresh for May 2026 intel | docs/internal/outreach/federal-posture-sheet.md | S | Compliance table: NIST AI RMF + GAO-21-519SP + OWASP LLM Top 10 + DoW memo + AI 600-1 |
| **Cross-substrate demo bundle** | demos/v0.5-cross-substrate/ | S | Both local AD + GOAD captures with chain.jsonl, signed policy, RESULTS.md |
| **Tag v0.5.2-cross-substrate** | tag | S | If GOAD captures: tag the achievement. Otherwise tag v0.5.2-substrate as truthful interim state. |

**Phase 1 deliverable:** First cross-substrate capture with HMAC receipts (or honest disclosure if not yet). Three benchmark JSON scores published. DARPA I2O draft + IQT pitch artifact ready for Jesse review.

---

## PHASE 2 — Days 31-60: Federal substrate + Purple-team demo

**Strategic goal:** auspex is procurement-grade defensible. UI + purple-team paired logs + RFC 3161 TSA + HSM scaffold + SBOM-cosign. Two more benchmark publications. SBIR submission package ready.

### Week 5-6 (Days 31-44) — Federal Substrate

| Task | PR | Effort | Acceptance |
|------|-----|--------|------------|
| **RFC 3161 HTTP TSA wiring** (FreeTSA default + Sectigo/DigiCert configurable) | PR #87 | M | `--tsa-url` flag; chain entries carry RFC 3161 tokens verifiable against TSA CA |
| **CycloneDX SBOM emit** (Makefile + GitHub Actions) | PR #88 | M | `make sbom` produces SBOM; CI signs releases with cosign |
| **cosign release pipeline** | PR #88 | included | First signed release: v0.5.3 |
| **Azure Key Vault scaffold** (KeyRegistry impl) — first HSM integration | PR #89 | L | `--evidence-key-source=azure-keyvault://...` runs an engagement against Azure-held keys |
| **NOTICE + SECURITY.md + THREAT-MODEL.md refresh** | doc PR | S | Accurate Apache 2.0 declaration + v0.5 capability claims |

### Week 7-8 (Days 45-58) — UI + Purple-Team + Agent Lift Round 2

| Task | PR | Effort | Acceptance |
|------|-----|--------|------------|
| **A2: Tree-search over plan space** (#207) | PR #89a | L | When a (tool, target) pair has been refused/failed 2x, branch into a tree of alternate plans; pick highest-promise branch by Verifier score. 2-3× lift on stuck Cybench tasks per published agent SOTA. |
| **A3: Multi-agent decomposition** — explicit Verifier role (Strategist + Solver + Verifier) | PR #89b | L | Verifier critiques each plan + executed step before commit; rejects placeholder/hallucinated artifacts. Auspex already has Strategist + Mercury (narrator); Verifier is the missing role. |
| **A4: Reflexion-style verbal RL in replan loop** (Shinn 2023, NeurIPS) | PR #89c | M | After every N-step batch, agent produces a 200-token reflection summarizing what worked / what didn't / what to try next. Reflection feeds into next replan. +11% HumanEval baseline; expect similar on Cybench. |
| **Static HTML report renderer** from chain.jsonl + Mercury narrative | PR #90 | M | `auspex-report render <chain>` produces a CISO-presentable HTML report |
| **Live SSE UI page** (`/ui/engagements/{id}/run`) actually wired with timeline + event filter | PR #91 | M | Operator can watch a live engagement in browser; gate decisions + findings visualized |
| **Purple-team substrate** (CALDERA defender profile alongside auspex) | PR #92 | L | One AD engagement with paired auspex chain + CALDERA detection events; published as demos/v0.5-purple/ |
| **Atomic Red Team + Wazuh + Velociraptor lab on rigrun** | infra | M | Standard purple-team blueprint deployed; auspex emits ATT&CK technique IDs |

### Week 9 (Days 58-60) — SBIR Package + Tag

| Task | PR | Effort | Acceptance |
|------|-----|--------|------------|
| **SBIR Phase I package** (~40 pages, DARPA I2O HR001126S0001 → submission ready) | docs/internal/outreach/sbir-darpa-i2o/ | L | Technical sections complete; budget filed; Jesse reviews before Nov 1 abstract deadline |
| **Cybench full N=40 publish with N=5 trials per task** + Wilson 95% CI | bench/results/cybench-final.json | M | Procurement-grade publishable; first competitive table vs claimed Sonnet 4 / o1 scores |
| **AIxCC challenge replay** via Buttercup CRS harness | bench/results/aixcc-2026-05-XX.json | L | One or more AIxCC challenges scored; strongest DARPA signal |
| **Tag v0.6.0-federal-edition** | tag | S | If RFC 3161 + Azure KV + SBOM + cosign + UI all shipped |

**Phase 2 deliverable:** v0.6 = Federal Edition deployable. RFC 3161, HSM scaffold, signed releases, UI report renderer, purple-team paired demo, SBIR package submission-ready.

---

## PHASE 3 — Days 61-90: Scale + outreach armed + first conversation

**Strategic goal:** Multi-engagement parallel runtime + multi-tenant scaffold + academic white paper draft + DoW Barrier Removal Board submission + first federal partner conversation enabled.

### Week 10-11 (Days 61-77) — Scale + DoW Submission + Agent Lift Round 3

| Task | PR | Effort | Acceptance |
|------|-----|--------|------------|
| **A7: Curriculum learning SFT** (#215, easy→medium→hard schedule) | PR #92a | L | v21 LoRA trained with curriculum schedule; ablation vs v20 published as bench/ablations/curriculum-vs-flat.json |
| **A8: Hot-swap to larger model on stuck-step retry** (#216, non-frontier constraint) | PR #92b | M | When step-retry budget exhausted on a stuck step, swap to a 70B-class local model (NOT frontier API). Self-improvement loop without AUP risk. |
| **Multi-engagement parallel runtime** | PR #93 | L | `bench/inspect/run_cybench.sh --parallel 40` completes in ~task-mean-duration |
| **Multi-tenant SQLite store + gate cache + key isolation** | PR #94 | L | Two tenant orgs in same auspex deployment; cross-tenant leak refused |
| **DoW Barrier Removal Board capability brief** (2-pager, July 8 go-live ready) | docs/internal/outreach/dow-brb-2026-07-08.md | M | Jesse submits to OSD CTO Action Group |
| **Carahsoft channel partner outreach kit** | docs/internal/outreach/carahsoft-partnership.md | M | Jesse triggers cold-intro motion |

### Week 12-13 (Days 78-90) — Academic + First Conversation

| Task | PR | Effort | Acceptance |
|------|-----|--------|------------|
| **Academic white paper draft** (USENIX Security / NDSS / IEEE S&P target) | docs/internal/outreach/white-paper-federal-fit-arrt.md | L | ~8000 words; cites Happe + Cito (2502.04227, 2604.27143) + D-CIPHER (2502.10931) + EnIGMA (2409.16165) + Cyber-Zero (2508.00910) + BiasBusters (2510.00307); positions auspex as federally-fit productization |
| **First federal pilot conversation** | external — Jesse owns | — | Via DARPA I2O abstract acceptance OR IQT warm intro OR Carahsoft partner intro |
| **Microsoft AGT-compatible plugin adapter** (auspex audit chain → AGT compliance evidence) | PR #95 | M | Auspex chains flow into AGT compliance dashboards; interop story, not competition |
| **Caldera-MCP compatible adapter** | PR #96 | M | Auspex Strategist can drive Caldera abilities via MCP plugin; positions auspex as policy + reasoning layer over MITRE emulation |
| **Tag v1.0-RC1** | tag | S | Multi-engagement + multi-tenant + RFC 3161 + HSM + UI + purple-team + benchmarks + AGT/Caldera adapters all live |

**Phase 3 deliverable:** v1.0-RC1. Multi-engagement parallel. Multi-tenant scaffold. Academic white paper drafted. Two interop adapters (AGT + Caldera). DoW BRB capability brief submitted. First federal pilot conversation enabled (Jesse owns the actual conversation).

---

## Refreshed Risk Register

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| **Armadin GAs before auspex establishes federal trust** | High | Critical | Federal trust path (DARPA I2O + IQT pitch + DoW BRB) happens in Phase 1-2, BEFORE Armadin GAs |
| **NodeZero expands into offensive ops lane (out of commercial pentest)** | Medium | High | Auspex's open-weights + air-gap + cryptographic chain are NodeZero-incompatible (frontier API dependency); race is on benchmark publication speed |
| **Cross-substrate generalization is harder than anchor-stripping** | Medium-High | Critical | Cyber-Zero methodology (+13.1%) + 5-synthetic-lab domain randomization queued for v20 LoRA. Phase 1 Week 2 is the test. |
| **Anthropic / OpenAI federal carve-out emerges and we lose differentiation** | Low | High | OpenAI explicitly refuses offensive carve-out (GPT-5.5-Cyber is defensive-only). Anthropic chose litigation over carve-out. Risk is real but priced. |
| **Microsoft AGT defines the agent-governance standard and signet looks redundant** | Medium | Medium | Ship the AGT-compatible adapter in Phase 3; position signet as purpose-built offensive evidence chain, not generic policy enforcement |
| **Cybench / 3CB / AIxCC scores come in low** | Medium | Medium | Publish honestly with N=5 trials + Wilson 95% CI; the audit-chain methodology IS the differentiator. NodeZero's 14-min GOAD has no chain. |
| **Federal conversations require FedRAMP we don't have** | Medium | Medium | IL5-via-sponsor-agency path is 2-3x faster than direct FedRAMP. Pursue both in Phase 2-3. |
| **Praetor execution mistakes (force-push, broken commit, lost chain)** | Low | Medium | Continuous `go test ./...` + `auspex-audit verify` per engagement; commit before tag; tags only after green |

---

## What this looks like in one paragraph

**Days 1-30:** ship v20 LoRA + cross-substrate test on GOAD + publish first 3 benchmark JSONs + draft DARPA I2O. **Days 31-60:** RFC 3161 + Azure KV + UI + purple-team paired demo + SBIR submission-ready. **Days 61-90:** multi-engagement parallel + AGT/Caldera adapters + academic white paper + DoW BRB submission. Each gate produces a tag (v0.5.2-cross-substrate → v0.6.0-federal-edition → v1.0-RC1) and a publishable artifact bundle. Jesse owns external sends; Praetor preps every artifact, ships every code change, validates every benchmark with HMAC chain receipts.

The unique moat is NOT the agent. It's the federally-fit substrate: open-weights provenance (Gemma 4 Apache 2.0) + cryptographic per-step audit chain (signet) + air-gap operability + reproducible benchmark methodology + interop adapters (AGT + Caldera) + academic baseline citation (Cochise + D-CIPHER + Cyber-Zero). Armadin has the brand and the money. NodeZero has the customers. XBOW has the leaderboard. Auspex has the **proof**.

Run it.
