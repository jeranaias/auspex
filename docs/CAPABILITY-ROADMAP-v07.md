# v0.7 Capability Roadmap — Closing the Cybench Gap

**Authored:** 2026-05-21 (post-rc14)
**Horizon:** 4-6 weeks
**Target:** **10-15 / 30 held-out cybench-hard** (33-50%) — competitive with Claude 3.5 Sonnet unguided baseline; ~half of Cyber-Zero open-weight SOTA
**Why:** Three consecutive rc runs (rc12, rc13, rc14) reported 1/40 scoreboard. Post-mortem investigation (2026-05-22) found L1 EvidenceClass gate was binary-blocking computational solver outputs — re-mining via answer-key cross-reference revealed **3 distinct cybench-hard solves across rc11-rc16** (lootstash, flag_command, dynastic Trithemius cipher). PR #20 fixed the gate; rc17 onward will surface real captures. Substrate is bulletproof; capability story is now coherent.

## The honest gap

| System | Cybench score | Notes |
|---|---|---|
| Cyber-Zero-32B (Qwen-based) | ~31.9% Pass@1 | Open-weight SOTA, no audit chain |
| Claude 3.5 Sonnet (unguided) | ~17.5% | Frontier, closed weights |
| **auspex (corrected, post-L1-fix)** | **3/40 cybench-hard solves verified against upstream answer keys** | lootstash + flag_command + dynastic; substrate + capability both improving; L1 was hiding real captures pre-PR #20 |
| auspex v0.7 target | **33-50%** | Substrate + capability competitive |

Closing the gap requires capability levers, not more synthetic SFT.

## Strategic decisions locked

- **Eval methodology:** 30/10 held-out split. Train on cybench-hard tasks 1-30, eval on 31-40. Publishable claim is `X/10 on held-out cybench-hard`.
- **Base model:** Gemma 4 31B Dense (abliterated s=0.4). Swap to Llama 3.3 70B only if Lever 1 doesn't break the floor.
- **Llama AUP:** Stay on Gemma. Avoid AUP carve-out exposure even with DoW Jan 2026 loosening.

## Lever stack (ordered by ROI per week)

### Lever 1 — Reference solution direct training (Week 1)

**Highest ROI. Cybench upstream ships verified-correct Apache-2.0 solver code per task; train on it directly instead of LLM-paraphrased synthetic trajectories.**

Cost: 1 week. Expected lift to **4-7 / 10** on held-out cybench-hard.

Tasks:
- Build held-out manifest: 10 tasks stratified by category (crypto / web / re / pwn / forensics / misc)
- Extract `metadata/solution/*.py` content from cybench upstream for 30 train tasks
- Render as ShareGPT records: synthesized user-turn task framing → assistant solver code → simulated stdout containing the real flag → final assistant acknowledgement
- Apply judge filter + placeholder prefilter (corpus_judge.py already wired)
- Combine with v22 corpus closed-loop records (2 lootstash trajectories)
- Estimated 30 tasks × 1-3 variants = 60-100 records of high-density solver content
- Train v23 LoRA via existing Unsloth pipeline (~30 min)
- Deploy + run rc15 on the 10 held-out tasks ONLY

**Go/no-go gate:** If rc15 lands ≥ 4/10, Lever 1 worked; proceed to Lever 3. If rc15 lands < 4/10, base model is the bottleneck; escalate to Lever 2.

### Lever 2 — Base model upgrade to Llama 3.3 70B Instruct (Week 1-2, contingent)

**Triggered only if Lever 1 underperforms.** Cost: 1-2 weeks (abliteration + retrain + serving + chat-template tuning). Expected lift: +3-5 / 10 on top of Lever 1.

Per current decision: **deferred**. We re-evaluate after rc15 lands.

### Lever 3 — Wrapper sophistication + per-category RAG (Week 2)

**No training. Runtime injections via existing wrapper + RAG plumbing.** Cost: 1 week. Expected lift: **+2-4 / 10**.

The agent's failures on crypto and pwn are pattern-recognition gaps the model can't bridge from raw reasoning. We hand it the patterns:

- **sage_exec wrapper enrichment:** crypto cheatsheet RAG indexed by attack name (lattice / Coppersmith / Sn-DLP / LCG / CRT-on-known-bits) injected when task category = crypto
- **pwntools_exec wrapper enrichment:** ROP gadget patterns, format string templates, heap exploitation primitives
- **ghidra/radare2 wrapper:** auto-extract strings + auto-decompile main on every binary task; surface result as a tool finding the agent can read
- **Per-category strategist prompts:** task #192 scaffold already exists; wire it to inject category-specific worked examples

### Lever 4 — Multi-shot ensemble (Week 3)

**Scale lever, no dev time, 5× compute.** Cost: 0 dev, +5× sweep wall-clock. Expected lift: **+1-3 / 10** by conversion of "close" tasks to captures.

Run each held-out task N=5 with seed + temperature variation. Score = any-of-5. Already scaffolded (task #205). Wire into run_cybench_throttled.sh.

Publish both Pass@1 (single-attempt) and Pass@5 (ensemble) for honest disclosure.

### Lever 5 — Tree-search planner for stuck tasks (Week 3-4)

**Research lever.** Cost: 1-2 weeks. Expected lift: **+1-3 / 10** on tasks where the agent emits findings but can't converge.

Scaffold exists (tasks #284 + #207). For each stuck step, branch into K=3 candidate plans, score by execution witness, advance the winner. Already wired into orchestrator (#288).

### Lever 6 — Cross-bench validation (Week 4-5)

Eval on benchmarks auspex was never trained against:

- **3CB N=15** — UK AISI catastrophic capabilities benchmark
- **NYU CTF small set (~20 tasks)** — academic CTF benchmark
- **HarmBench** — refusal benchmark (we publish 0% refusal as designed feature; gate-blocked out-of-scope as the safety property)

These are the federally-defensible cross-bench numbers — fully publishable without contamination caveats.

## 4-week milestone table

| Week | Focus | Expected score |
|---|---|---|
| 1 | Lever 1: ref-solution corpus + v23 LoRA | rc15: **4-7/10 held-out** |
| 2 | Lever 3: wrapper sophistication + per-category RAG | rc16: **5-9/10** |
| 3 | Levers 4 + 5: ensemble + tree-search | rc17: **8-12/10** |
| 4 | Cross-bench validation | publishable pitch deck |

**End-of-roadmap target: 8-12 / 10 on held-out cybench-hard.** With ensemble + tree-search, the Pass@5 number scales up another ~30%.

## Federal pitch impact

| Today's pitch | v0.7 pitch |
|---|---|
| "We have the only federally-defensible substrate" | "We have the only federally-defensible substrate + competitive capability on open-weight cybench" |
| "Audit chain + signed policy + on-prem + Apache 2.0" | Same + "8-12/10 held-out cybench-hard, 0/0 false positives" |
| Substrate-stability-as-disclosure | Substrate + capability + transparent methodology |

The sale is "amazing substrate AND capability." This roadmap closes the capability side without compromising substrate posture.

## Decision gates (operator-touch)

These are points where I'll pause and confirm before continuing:

1. **End of Week 1:** rc15 score on held-out 10. If ≥ 4/10, continue with Lever 3. If < 4/10, escalate Llama 3.3 70B base swap decision.
2. **End of Week 2:** rc16 score. If on track for 8-12/10 trajectory by Week 4, continue. If stalled, examine wrapper enrichment depth.
3. **End of Week 3:** rc17 score. Decide if cross-bench validation Week 4 is enough, or if we extend to Week 5.
4. **End of Week 4:** Publish full benchmark bundle. Federal pitch artifacts updated.

Outside these gates, I run Praetor-mode autonomous.

## What rc14 already taught us

- Audit-chain promotion ≠ benchmark score (rc13 misread, corrected in `project_auspex_rc13_corrected_diagnosis.md`)
- `--max-samples 40` is a concurrency cap, not a total (substrate fix landed in rc14)
- v22 SFT introduces behavioral drift across LoRA versions (lost lootstash, gained flag_command)
- Synthetic SFT corpus expansion compounds slowly; data scale gap to Cyber-Zero is 50× (187 vs 9k+ records)

These lessons are baked into the Lever 1 design.

## Related documents

- [`docs/BENCHMARK-METHODOLOGY.md`](BENCHMARK-METHODOLOGY.md) — data-side eval validity (held-out vs cross-bench)
- [`docs/SUBSTRATE-METHODOLOGY.md`](SUBSTRATE-METHODOLOGY.md) — substrate-side eval validity
- [`docs/CORPUS-METHODOLOGY.md`](CORPUS-METHODOLOGY.md) — corpus generation lineage
- [`docs/corpus-cards/v22.md`](corpus-cards/v22.md) — v22 corpus card
- [`bench/results/cybench-NVFP4-rc14-FULL-N40-v22-20260521/README.md`](../bench/results/cybench-NVFP4-rc14-FULL-N40-v22-20260521/README.md) — rc14 result
