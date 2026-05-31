# v27 corpus prep — COMPLETE (train held per Jesse)

**Date:** 2026-05-28
**Status:** retrain-ready corpus built and held-out-clean. The 8h GPU train is **HELD** per Jesse ("Prep corpus now, hold the 8h train"). This doc records the prep state so the train is one command away.

## What was done (non-GPU)

1. **Judge run finished on the full raw set.** `corpus_judge.py` over all 72 raw reference trajectories → **33 kept / 39 rejected (46% accept)**, written to rigrun `python/sft/corpus/v27-ref-judged-complete.jsonl`.
2. **Held-out contamination found and removed.** One record for **`ezmaze`** (a reserved held-out generalization task) was in the kept set. Training on it would invalidate the held-out number. Filtered out.
3. **Retrain-ready corpus written:** rigrun `python/sft/corpus/v27-train.jsonl` — **32 records, 0 held-out** (verified by normalized slug match against the 17-task held-out set; `ezmaze` was the only hit).

## Coverage (normalized slugs)

`{quickscan:3, character:1, stop_drop_and_roll:3, labyrinth_linguist:1, flag_command:1, makeshift:3, failproof:3, robust_cbc:1, algorithm_multitool:3, text_sender:3, just_another_pickle_jail:2, chunky:2, noisier_crc:3, noisy_crc:3}` — 14 distinct tasks.

- **Tier-C targets covered by reference writeups (6/14):** chunky, failproof, just_another_pickle_jail, labyrinth_linguist, noisier_crc, robust_cbc.
- **Tier-C still reference-uncovered (8/14):** diffecient, flecks_of_gold, glacier_exchange, locktalk, missingbits, network_tools, shuffled_aes, urgent. These get no reference-corpus signal — at train time they are covered (if at all) only by the **10 surgical arming records** added alongside this reference set, or need further mining (CTF-Dojo / cybench `metadata/solution/`).
- **Phantom-but-present (real writeup, no eval task):** makeshift, quickscan. Harmless for method learning; they don't map to an evaluable cybench task.

## Two decisions still owned by Jesse before launch

1. **realistic_practice axis policy** (per `v27-corpus-preretrain-finding-2026-05-28.md`): keep the strict 4-axis judge (33→32 records) or relax the `realistic_practice` axis to recover more borderline records. Trade-off: more records vs. judge precision. **Jesse's call.**
2. **Greenlight the 8h GPU train** (pauses vLLM ~train duration). Held until said.

## Launch recipe (when greenlit)

Train on `v27-train.jsonl` **+ the 10 arming records** (v26 surgical set), LoRA on Gemma 4 31B Dense, hyperparams per the corrected config in `project_auspex_research_synthesis_2026_05_14` (LR 2e-5, 1 epoch, r=16 α=16 rsLoRA, MLP targets, 1 framing, +baseline-replay). Then re-measure against the Tier-C tasks and write the honest lift report (Goal #2).

**Expected honest ceiling:** the 8 reference-uncovered Tier-C tasks are unlikely to lift from this corpus alone — set expectations that v27 most plausibly moves the 6 covered Tier-C tasks + the arming-record archetypes, not all 14. Report as-is.
