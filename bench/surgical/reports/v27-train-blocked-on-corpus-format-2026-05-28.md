# v27 train — mining DONE, train blocked on corpus-format lineage

**Date:** 2026-05-28
**State:** Tier-C mining complete + corpus staged. The GPU train was attempted, failed on a corpus-format mismatch, and **production vLLM was restored to healthy before any further attempt.** The retrain is gated on resolving how conversation-format records reach training — NOT on GPU availability.

## What completed (non-GPU, committed/staged)

1. **Tier-C trajectory mining DONE.** `python/sft/mine_tierc.py` (committed) deterministically built 4 faithful arming records for the no-prior-arming Class-B tasks — shuffled_aes, missingbits, network_tools, flecks_of_gold — grounded by construction in each task's verbatim `inspect_evals` reference solver + canonical flag (from eval.yaml). Validated: 4/4 records, flag in terminal turn, schema matches v26.
2. **Decontaminated + folded corpus staged:** rigrun `python/sft/corpus/v27.jsonl` = 179 (v26 minus the 3 held-out tasks) + 4 Tier-C = **183 records, held-out-CLEAN.**

## Why the train did not complete (3 substrate snags, all resolved-or-documented)

1. System `python3` lacks ML deps → use `/opt/rigrun-vllm/bin/python3` (transformers 5.5.4, torch 2.10, peft, trl). **Resolved.**
2. **Corpus-format mismatch (the blocker):** `train.py:208` builds the training text as `ex["prompt"] + "\n\n### Solution:\n" + ex["completion"]` — it consumes the **`prompt`/`completion`** schema produced by `corpus-prep.py` (the writeup path; see `v19-final.jsonl` keys: prompt/completion/title/tags/…). But `v26.jsonl`, the arming records, and the cybench trajectories all use the **conversations** schema (`system`/`conversations`/`mask`). `train.py` has no conversations code path → `KeyError: 'prompt'`.
3. Therefore the production `v25` LoRA was **not** trained from `v26.jsonl` directly — it came from a `prompt/completion` `-final` corpus. **The lineage from conversation-format records (arming/cybench/v27-tierc) to the actual training input is unverified.**

## Why I did NOT force a converter + retrain tonight

A naive conversations→prompt/completion flattening is a *training-data framing* change, and `project_auspex_v12_corpus_regression` is explicit that framing changes have regressed this model to 0/1. Guessing the conversion and retraining risks **shipping a regression to the currently-healthy production model**. Production vLLM is good right now (serving `gemma-4-31b-abliterated` + `auspex-gemma-ctf-v25`); the correct move is to resolve the format lineage properly before stopping it again. Repeated production-vLLM stops for trial-and-error training is the wrong trade.

## Exact next steps (clean, one focused run)

1. **Resolve the lineage:** find how the production `v25`/`v17` LoRA's conversation-format records were converted to `prompt/completion` (look for a `-final` build step / converter the prior trains used; `merge_corpus_v11.py`, `corpus-prep.py` modes, or a chat-template flatten). Match it exactly.
2. Convert `v27.jsonl` → `v27-final.jsonl` (prompt/completion) **via that same converter** — not an ad-hoc one.
3. Stop vLLM (`kill <vllm-pid>`), train `/opt/rigrun-vllm/bin/python3 train.py --base gemma-4-31b-it-abliterated --dataset corpus/v27-final.jsonl --output checkpoints/gemma-4-31b-ctf-v27 --epochs 1 --lora-rank 16 --lora-alpha 16`, restart vLLM via the staged `/tmp/restart-vllm-v27.sh` (adds the v27 adapter alongside v25).
4. Re-measure the 4 Class-B tasks via `arm_one_task.sh verify`; write the honest lift report.

## Staged artifacts (ready)

- `python/sft/mine_tierc.py` (committed) + `corpus/v27-tierc.jsonl` (4 records, on rigrun)
- `corpus/v27.jsonl` (183, decontaminated, held-out-clean, on rigrun)
- `/tmp/restart-vllm-v27.sh` (exact production cmdline + v27 adapter) + `/tmp/restart-vllm-orig.sh` (used to restore tonight)

## Honest expectation (unchanged)

Even once trained, the 4 Class-B tasks are very hard (binary patch, RSA reconstruction, AES cryptanalysis, ROP pwn); one trajectory each is an increment, not a guaranteed +4. The decontamination (clean held-out) is the reliable win for the federal pitch. Report whatever the re-measure actually shows.
