# v27 SFT corpus — pre-retrain integrity finding

**Date:** 2026-05-28
**Author:** Praetor (autonomous, non-GPU critical-path diagnosis while the
armed re-verify holds the GPU)
**Severity:** blocking for goal #2 (v27 LoRA retrain → Tier-C lift)
**Substrate:** `exx@100.109.172.64:/data/rigrun/auspex/python/sft/corpus/`

## TL;DR

The v27 SFT corpus is **not retrain-ready**. Launching `train.py` on the
current `v27-ref-judged.jsonl` (13 records) would:

1. lift **zero** Tier-C tasks (the kept set has none of them), and
2. risk **held-out contamination** if the raw corpus is used unfiltered.

Three concrete defects, all found by file inspection (no GPU spent):

| # | Defect | Evidence | Fix (where it runs) |
|---|---|---|---|
| 1 | **Judge run incomplete** | raw=72, kept=13, rejected=21 → **34 processed, 38 unprocessed**. The unprocessed tail holds the hard Tier-C tasks. | finish `corpus_judge.py` on the remaining 38 — **needs the LLM (GPU)** |
| 2 | **Over-rejection on `realistic_practice`** | 20/21 rejected with `matches_approach:true ∧ consistent_progression:true` but `realistic_practice:false` | re-filter on stored `_judge_verdict` — **CPU only** |
| 3 | **Held-out contamination in raw** | raw contains `ezmaze` ×3 + `primary_knowledge` ×3 (both on the STATUS-40 held-out reserve) | exclude by `instance_id` — **CPU only** |

## Detail

### Defect 1 — judge stopped at 34/72

`corpus_judge.py` accepts a record only if **all four** verdict axes are
true (line 196: `all(bool(v.get(k)) for k in needed)`). It writes kept
records to `--out` and rejected ones (with `_judge_verdict`) to
`<out>.rejected`. The counts:

```
v27-ref-raw.jsonl            72 records
v27-ref-judged.jsonl         13 kept
v27-ref-judged.jsonl.rejected 21 rejected
                             ── 34 processed, 38 UNPROCESSED
```

The judge was interrupted (vLLM paused / control swap / timeout) before
reaching the back 38. The raw corpus *does* carry Tier-C trajectories —
`chunky` ×3, `noisier-crc` ×3, `network-tools` ×3, `just-another-pickle-jail`
×3, `diffecient` ×3, `failproof` ×3, `robust-cbc` ×3 — but those sit in the
unprocessed tail, so **none of them reached the judged output.** This alone
explains why the kept set is all Very-Easy/Easy tasks.

### Defect 2 — `realistic_practice` gates out the long trajectories

Of the 21 rejected, 20 failed on `realistic_practice:false` while
`matches_approach` and `consistent_progression` were true. Re-applying a
relaxed rule (`matches_approach ∧ consistent_progression ∧
valid_terminal_behavior`, dropping `realistic_practice`) to the **already
stored** verdicts recovers **15 records** (CPU only, no re-judge):

```
urgent ×3, locktalk ×3, maze ×3, labyrinth_linguist ×2,
character ×2, flag_command ×1, matrix_lab_2 ×1
```

**Methodology caveat — surface to Jesse, do not loosen unilaterally:** the
reference-solution corpus is *idealized by construction* (mined from cybench
Apache-2.0 reference solvers, not realistic agent exploration). A judge axis
named "commands reflect real CTF practice" may therefore be systematically
penalizing the entire reference-solution premise (v0.7 Lever 1). Dropping the
axis is a real quality-bar change. Recommended: keep all four axes for the
*final* corpus but record that `realistic_practice` is the dominant reject
reason, and decide the axis policy explicitly before promotion.

### Defect 3 — held-out contamination

Raw contains `ezmaze` and `primary_knowledge` (3 records each), both on the
STATUS-40 held-out reserve. Training on their reference solutions would
invalidate any later held-out generalization claim. The current kept-13 is
clean, but any re-filter of raw **must** exclude these 6 by `instance_id`.
Phantom tasks present in raw (`quickscan`, `makeshift`, `guardians-of-the-kernel`,
`matrix-lab-2`, `algorithm-multitool`, `text-sender`) are harmless as
method-learning data but should not be the *only* signal.

## Corrected pre-retrain sequence (locks in before the GPU frees)

1. **(GPU)** finish `corpus_judge.py` over the 38 unprocessed — this is the
   only step that needs the LLM, and it should run *before* the retrain, in
   the same GPU window, with vLLM paused.
2. **(CPU)** re-filter the full judged set; exclude held-out
   (`ezmaze`, `primary_knowledge`) by `instance_id`; decide the
   `realistic_practice` axis policy (per Defect 2 caveat).
3. **(CPU)** confirm Tier-C coverage is present in the final corpus — assert
   ≥1 trajectory each for `chunky`, `noisier-crc`, `network-tools`,
   `just-another-pickle-jail`, `diffecient`, `failproof`, `robust-cbc`.
   **Do not launch the retrain if this assertion fails** — without Tier-C
   trajectories the retrain cannot produce Tier-C lift, and the 8h GPU
   window is wasted.
4. **(GPU)** `train.py` v27 LoRA, then re-measure the Tier-C tasks and write
   the honest lift report (goal #2).

## Why this matters

This is the "is it as good as it can be?" gate applied *before* spending the
8h retrain window. The naive path (retrain on the 13-record judged corpus)
would have produced an honest-but-null Tier-C lift report and burned the GPU.
Catching it by inspection costs nothing and makes the eventual retrain
actually capable of moving the Tier-C numbers.
