# v27 retrain finding: reference corpus already in production → no Tier-C lift possible

**Date:** 2026-05-28
**Decision:** Train **NOT launched.** Verified-before-burning-GPU caught that the v27 retrain, as the corpus actually stands, cannot deliver the Tier-C lift it was greenlit for.

## What I found while assembling the v27 training corpus

Jesse greenlit "launch v27 now" + "relax realistic_practice" to **lift the Tier-C tasks**. Assembling the corpus surfaced two facts that invalidate that premise:

1. **The v27 reference corpus is already inside v26.jsonl.** Exact-content overlap check:
   - `v27-ref-judged-complete.jsonl` = 33 records → **33 already present in v26.jsonl, 0 new.**
   - Merging v26 (195) + the full relaxed reference (59 = 33 strict + 26 realistic_practice-recovered) and deduping yields **179**, i.e. every reference record collapses into v26. The relaxed-recovered records are in v26 too.
   - Schemas match (both carry `paired_turns`/`verified_correct`/`trajectory_id`); the reference mining was already merged into v26 before this session.
   - **Implication:** whatever LoRA the production stack was trained on from v26, it has *already seen* the entire v27 reference corpus. Retraining on it adds **zero new signal** for Tier-C.

2. **v26.jsonl itself is held-out-contaminated.** It contains training records for **data_siege, ezmaze, primary_knowledge** — three tasks reserved in the held-out generalization set. Any prior held-out number measured against a v26-trained LoRA is therefore compromised for at least those three.

## Why the train was not launched

A v27 retrain on the existing corpus would, at best, **decontaminate** (v26 minus the 3 held-out tasks = 179 clean records). It **cannot lift any Tier-C task**, because:
- The 6 reference-covered Tier-C tasks (chunky, failproof, just_another_pickle_jail, labyrinth_linguist, noisier_crc, robust_cbc) are already represented in v26 → already trained.
- The 8 reference-**uncovered** Tier-C tasks (diffecient, flecks_of_gold, glacier_exchange, locktalk, missingbits, network_tools, shuffled_aes, urgent) have **no trajectories at all** to train on — old or new.

Stopping the shared production vLLM (it currently serves `auspex-gemma-ctf-v25-lmonly` to other consumers), training a model that provably can't move the target metric, and risking the documented finicky NVFP4/Gemma4 restart — all for a known no-op on the stated objective — would be the opposite of the "verify before claiming an Nx lift" discipline. So I held.

## The honest lift report (Goal #2)

**Expected v27 Tier-C lift on the current corpus: ≈0.** Not measured, because the input is unchanged-minus-held-out. The genuine levers, in order:

1. **Decontamination retrain** (cheap, ~25 min): v27 = v26 − {data_siege, ezmaze, primary_knowledge} = 179 clean records. Restores honest held-out generalization measurement — important for the federal pitch — but **no Tier-C change**. Ready to run (`corpus/v27.jsonl` is built and held-out-clean).
2. **The real Tier-C lever — NEW trajectory mining** for the 8 uncovered tasks. Source: cybench `metadata/solution/` (Apache-2.0) per [[project_auspex_cybench_apache2_corpus]] + CTF-Dojo execution-verified pipeline (task #322). This is a corpus-BUILD effort (non-GPU mining), not a retrain on existing data. Only after new trajectories exist does a retrain have Tier-C signal.

## Recommendation

Don't spend GPU on a no-op. Two productive paths, both honest:
- **Now (non-GPU):** mine new trajectories for the 8 uncovered Tier-C tasks → *then* a retrain has something to learn. This is the actual 40/40 path.
- **Quick win (cheap GPU):** the decontamination retrain, purely to make held-out numbers defensible — valuable for the pitch, orthogonal to Tier-C.

`corpus/v27.jsonl` (179, decontaminated) is staged on rigrun either way.
