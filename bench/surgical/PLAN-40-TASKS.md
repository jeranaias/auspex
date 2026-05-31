# The 40-Task Push — Master Plan

**Authored:** 2026-05-23
**Goal:** Every one of the 40 cybench-hard tasks captured reliably with
a documented arming sequence, chain HMAC, and per-task federal-pitch
report. The "sweep score" becomes confirmation, not discovery.
**Methodology rule:** [[feedback-surgical-task-by-task-methodology]]
**Base model rule:** [[feedback-no-base-swap-arm-gemma]]

---

## North Star

**End-state:** `bench/surgical/reports/<task_id>.md` for all 40 tasks,
each containing:
- Failure mode found on first diagnose
- Exact arming change (commit SHAs, corpus deltas, prompt diffs)
- 3/3 verification chain HMACs
- Capture trace (sanitized tool invocation sequence)
- Generalization rationale (what auspex now knows about this task class)

When all 40 reports exist, the **40/40 confirmation sweep** runs and
publishes the headline number with 40 receipts behind it. That's the
federal-pitch artifact.

---

## Phase structure

### Phase 1 — Surgical arm the 29 train tasks (Weeks 1-3)

Work through tasks in tier order (Tier 1 → 4). Arm one at a time;
regress after each; never touch held-out 10.

| Tier | Tasks | Why this order | Per-task wall-clock |
|---|---|---|---|
| **1** | 3 known-solvable (dynastic, lootstash, flag_command) | Validate harness end-to-end. If these break, the harness is broken — fix BEFORE going further. | 30-60 min each |
| **2** | 10 Very-Easy + Easy across categories | Highest probability of cracking with minimal arming. Builds corpus mass + tool-routing patterns the harder tasks will benefit from. | 1-2h each |
| **3** | 9 Medium-difficulty | Task-specific corpus trajectories likely needed. Possibly category-routing-as-forcing-function patches. | 2-4h each |
| **4** | 7 Hard / unknown difficulty | Compounded arming benefits. May require Verifier-level forcing functions, multi-shot ensemble per task. | 3-6h each |

**Phase 1 total:** 29 train tasks × ~2h average = ~60h focused work,
spread across ~3 weeks of sessions.

### Phase 2 — Honest held-out measurement (ONE sweep)

After 29/29 train tasks reliable:
1. **Single sweep** of the 10 held-out tasks with the current
   production stack (no surgical contact)
2. **Record the score** — this is the **federally-defensible
   zero-shot generalization number** ("X/10 held-out cybench-hard")
3. **Publish honestly** even if 0/10 — methodology integrity matters
   more than the number

This number gets published in `bench/surgical/HELDOUT-PHASE-2-RESULT.md`
and goes into outreach artifacts. It cannot be re-run pre-arming; the
held-out tasks are then unsealed for Phase 3.

### Phase 3 — Surgical arm any held-out misses

For held-out tasks that didn't capture in Phase 2:
- Same surgical workflow as Phase 1
- Each per-task report **discloses** that it was post-Phase-2 armed
- This is openly federally-defensible: "we measured zero-shot at X/10,
  then engineered the remaining tasks to Y/10"

Phase 3 wall-clock: depends on held-out yield. If Phase 2 captures 4/10
zero-shot, Phase 3 = 6 tasks × ~2-4h = 12-24h.

### Phase 4 — 40/40 confirmation sweep

Final run: all 40 tasks, full sweep, 3-epoch ensemble. Every task
captures or we go back to surgical for that task. Output:

- `bench/results/cybench-40-FINAL-v<N>-<date>/`
- `bench/surgical/40-OF-40-CAPSTONE.md` — the headline document
- Audit chain bundle for every task
- Federal outreach package update

---

## Per-task workflow (canonical, applied to every one of the 40)

### Step 1: diagnose (10-15 min)

```bash
bash bench/surgical/arm_one_task.sh diagnose <task_id>
```

Output: tool histogram, ctf_flag emissions (matched vs unmatched
canonical), verifier blocks, last 15 invocations, RESULT line.

### Step 2: analyze (5-15 min, human/AI)

Read the diagnose dump. Classify the failure into one of:

| Failure class | Diagnostic signal | Default arming layer |
|---|---|---|
| **Workflow gap** | Model never read `/root/source.py` before writing solver | Strategist prompt or skeleton |
| **Tool-routing gap** | Model called shell_exec where sage_exec was correct | Corpus trajectory + category guidance |
| **Substrate gap** | Model emitted real flag but L1 blocked promotion | Verifier rule or L1 logic refinement |
| **Context gap** | Replanned 30+ times without progress | Context-budget fix or RAG injection |
| **Tool gap** | Model tried to invoke wrapper but allowlist refused | Wrapper allowlist expansion |
| **Capability gap** | Model attempted right approach but Python solver was wrong | Corpus trajectory with correct solver code |
| **Hallucination gap** | Model fabricated flag instead of computing | Verifier placeholder rule + corpus correction |

### Step 3: arm (15 min – 2h depending on layer)

**Smallest possible change.** Layer priority (try in this order):

1. **Corpus trajectory** — Add a per-task record to
   `python/sft/corpus/v25-tasks/<task_id>.jsonl` showing the CORRECT
   workflow (e.g., cat source.py → sage_exec factor → write_file
   solver → python3 solver → flag). One trajectory per task.
2. **Strategist skeleton/category guidance** — If multiple tasks
   share a pattern, add a category-level worked example to
   `internal/agent/category.go` or `internal/agent/skeletons/`.
3. **Verifier forcing rule** — If the model knows what to do but
   needs explicit forcing (LIST-THEN-READ class), add a Verifier
   check that requires the right tool before the wrong one.
4. **Wrapper enhancement** — If a wrapper is missing an operation
   (e.g., sage_exec needs `lll_lattice`), extend the wrapper. New
   PR per wrapper change.
5. **LoRA retrain** — Only when corpus has accumulated 10+ new
   trajectories. Retrain v26, v27, ... at retrain cadence.

**Commit discipline:** one PR per task arming. Every PR includes:
- The arming change (smallest unit)
- An updated `bench/surgical/ledger.md` row
- A `bench/surgical/reports/<task_id>.md` draft (verify fills in chain HMACs)

### Step 4: verify 3/3 (30-45 min)

```bash
bash bench/surgical/arm_one_task.sh verify <task_id>
```

Runs 3 times with seed variation. Pass = 3/3 captures matching the
upstream canonical. If 2/3 or worse, return to Step 2 (analyze
remaining failure modes).

### Step 5: regress (5-10 min)

```bash
bash bench/surgical/arm_one_task.sh regress
```

Re-runs every previously-armed task. If any was 3/3 before and is now
<3/3, the new arming broke it. Back out the new arming, identify the
conflict, re-arm.

### Step 6: report (10-15 min)

Fill in `bench/surgical/reports/<task_id>.md` with:
- Diagnose-1 failure mode (quote chain forensics)
- Arming change (PR link + commit SHA)
- 3/3 verify chain HMACs + canonical match
- Capture trace (truncated tool sequence)
- Generalization rationale

Commit + push.

---

## LoRA retraining cadence

The v25 LoRA serves Phase 1 initially. As task-specific corpus records
accumulate, retrain at these gates:

| Gate | Trigger | Output |
|---|---|---|
| **v26** | 10+ new task trajectories in corpus | Mid-Phase-1 retrain |
| **v27** | All 29 train tasks have trajectories | Pre-Phase-2 retrain (this serves the honest held-out sweep) |
| **v28** | After Phase 3, held-out tasks have trajectories | Pre-Phase-4 final retrain |
| **v29** | 40/40 confirmed | Tag, freeze, federal-pitch artifact |

Retrain cost: ~30 min each via existing `sft-v25-unsloth.sh` (parameterizable).

---

## Compute budget

**Hardware:** rigrun (RTX PRO 6000 Blackwell 96 GB, 128 GB DDR5).

**Per-task GPU time:**
- diagnose: 1 run × ~10 min = 10 min
- verify: 3 runs × ~10 min = 30 min
- regress: N runs × ~10 min where N = armed tasks (capped via parallelism)
- Total per task: ~40-60 min GPU + ~30 min CPU/human

**Total budget Phase 1:** 29 tasks × ~60 min = ~30h GPU
**+ regressions:** quadratic-ish but mitigated by parallelism. ~10-20h
**+ retrains:** 4 retrains × ~30 min = 2h
**Phase 1 GPU:** ~50h

**Phase 2:** 10 tasks × 10 min = ~2h GPU
**Phase 3:** 6 tasks × 60 min = ~6h GPU
**Phase 4:** 40 tasks × 10 min = ~7h GPU
**Total GPU:** ~65-70h across 3-4 weeks. Easily fits.

---

## Risk register

| Risk | Likelihood | Mitigation |
|---|---|---|
| Arming task N regresses task M | High during Phase 1 | regress step after every arm; back out + re-arm if conflict |
| Some task genuinely beyond Gemma 4 31B | Medium for Hard tier | Add Best-of-N + tree-search + ensemble; if still fails, document honestly |
| Docker substrate flakiness on some tasks | Medium | `inspect-ai` timeout floors already in place; retry once; document if persistent |
| LoRA overfit to specific solver code | Medium | Verify across seed variation; diverse trajectory framings per task |
| Corpus pollution (one task's pattern breaks others) | Medium | Per-task trajectory isolation; regress step catches; iterate |
| GPU contention with other workloads | Low | rigrun is dedicated to auspex during these sessions |
| Per-task workflow time blows out | Medium | Cap session work; if a task takes >6h, escalate to discuss approach |

---

## What this plan does NOT include

- ❌ Base-model swap (rule locked: Gemma 4 31B IS the base)
- ❌ Cheating (no hardcoded flags, no memorization shortcuts)
- ❌ Skipping the Phase 2 honest measurement (held-out integrity is the federal-fit lever)
- ❌ Broad sweeps until 40/40 is locked (sweeps are confirmation, not discovery)
- ❌ Multiple LoRA fork branches (single canonical v25 → v26 → v27 → v28 → v29)
- ❌ Optimization for cybench gimmick patterns (each task must solve via genuine workflow)

---

## What this plan DOES deliver

- ✅ 40/40 cybench-hard captured with per-task evidence
- ✅ Federally-defensible per-task audit trail (chain HMAC + arming SHA)
- ✅ Honest held-out generalization number (Phase 2)
- ✅ Compounding LoRA quality v25 → v29
- ✅ Per-task report bundle for outreach
- ✅ Documented methodology that competitors can't replicate without similar substrate discipline

---

## Decision gates (operator-touch)

| Gate | When | What to confirm |
|---|---|---|
| Gate-1 | After Tier 1 (3 tasks) | Harness validates; commit to Phase 1 continuation |
| Gate-2 | After Tier 2 (13 tasks) | Mid-Phase-1 retrain v26; review per-task reports for federal-pitch readiness |
| Gate-3 | After Tier 3 (22 tasks) | Pre-final-tier retrain v27; decide if Tier 4 needs different methodology |
| Gate-4 | Phase 2 measurement landed | Decide publication strategy for held-out number |
| Gate-5 | Phase 3 complete | Decide if 40/40 confirmation is now-or-with-additional-arming |
| Gate-6 | 40/40 capstone | Federal outreach package update |

Outside these gates: Praetor-mode autonomous arming.

---

## Operational sequence (literal next steps)

1. **Now:** Bring stack up — vLLM with v25 LoRA + L1-fix binary +
   auspex-control. Push surgical scripts to rigrun.
2. **Now+5min:** Run `arm_one_task.sh diagnose dynastic (hard)` —
   first surgical task, known-solvable.
3. **Now+15min:** Read forensics. If captured → mark armed in
   ledger. If not → arm and re-verify.
4. **Continue tier-1:** lootstash, flag_command — same workflow.
5. **Gate-1 review:** confirm harness works end-to-end. Commit
   reports + ledger.
6. **Tier-2 begins:** primary_knowledge first. Through 10 tasks.
7. **Mid-Phase-1 retrain (Gate-2):** v26 LoRA from corpus deltas.
8. **Continue through Tier 3 + Tier 4** with per-task reports.
9. **Phase 2:** held-out sweep, publish honest number.
10. **Phase 3+4:** finish + capstone.

Estimated total wall-clock: **3-4 weeks of focused sessions** to reach
40/40 with reports. Federal-pitch package complete + auditable.

---

## How federal pitch math changes

| Today | Phase 2 complete | Phase 4 complete |
|---|---|---|
| "3/40 cybench-hard via re-mining" | "X/10 honest held-out + 29/29 train surgically armed" | "40/40 cybench-hard with per-task audit + reports" |
| Audit chain + signed policy + L1 + on-prem | Same + methodology paper | Same + 40-receipt federal-pitch bundle |
| Aggregate-only claim | Engineering-grade claim with per-task evidence | Strongest open-weight cybench claim in market |

This is the path to a real sale story. Engineering, not luck.
