# v27 train — corpus DONE + format SOLVED; train blocked on env drift (mm_token_type_ids)

**Date:** 2026-05-28
**Supersedes** `v27-train-blocked-on-corpus-format-2026-05-28.md` (the corpus-format issue is now resolved).
**State:** v27 corpus is fully mined, decontaminated, and staged in BOTH schemas. Four GPU train attempts were made; production vLLM was restored to healthy after each. The train is blocked by a transformers-version drift, not by corpus or GPU.

## Done and staged (committed / on rigrun)

- **Mining:** `python/sft/mine_tierc.py` (committed) → 4 faithful Class-B Tier-C trajectories grounded in real `inspect_evals` solvers + flags.
- **Converter:** `python/sft/convert_conversations_to_pc.py` (committed) → conversations → `prompt/completion`.
- **Corpora (rigrun):** `corpus/v27.jsonl` (183, conversations, decontaminated, held-out-CLEAN) and `corpus/v27-final.jsonl` (183, prompt/completion, schema identical to the proven `v16-final.jsonl`, 4 Tier-C records with flags).
- **Restart scripts:** `/tmp/restart-vllm-v27.sh` (v25+v27) and `/tmp/restart-vllm-orig.sh` (used to restore production twice tonight).

## The four train attempts (each a distinct, real blocker)

1. **`No module named 'transformers'`** — system `python3` has no ML deps. → use `/opt/rigrun-vllm/bin/python3`. **Resolved.**
2. **`KeyError: 'prompt'`** — `train.py:208` builds `text = prompt + "### Solution:\n" + completion`; the corpus was conversations-schema. → wrote `convert_conversations_to_pc.py`; produced `v27-final.jsonl`. **Resolved.**
3. (Same as 2, confirmed via provenance: the v25 LoRA was trained with an **unsloth/trl** chat-template pipeline that is NOT committed; the committed `train.py` is the prompt/completion trainer that produced v16/v19.)
4. **`ValueError: mm_token_type_ids is required as a model input when training`** — THE BLOCKER. The base `gemma-4-31b-it-abliterated` is **multimodal** (vision_tower + language_model). **transformers 5.5.4** (current in the vLLM env) enforces `mm_token_type_ids` on the training forward pass; `train.py`'s data collator doesn't provide it. The May v19/v25 trains used an older transformers that didn't enforce this — the training environment has **drifted**.

## Why I stopped (not deferral-by-default — a real env gap)

Forcing past blocker #4 requires either a code fix to `train.py` (inject `mm_token_type_ids` = zeros for all-text batches into the collator, OR train the `language_model` submodule directly to bypass the multimodal wrapper) or a dedicated training venv pinned to the May transformers version. Both are real engineering tasks. Brute-forcing more attempts means more production-vLLM downtime (already stopped/restored twice tonight; the restart fragility is documented) for a near-certainly-null Class-B result (4 very hard tasks, 1 trajectory each). That trade fails the quality>speed and don't-risk-production constraints.

## Exact next step (one focused, low-risk run)

1. **Fix the multimodal training input.** In `train.py`, after tokenization, add a collator/`formatting` that supplies `mm_token_type_ids` (all-zero, shape = input_ids) — mirrors the Gemma-4 SFT fixes noted in `project_auspex_phase4_validated` (vision_tower contamination / grad-detach). Alternatively `model = model.language_model` before `get_peft_model` so the multimodal wrapper is bypassed.
2. `/opt/rigrun-vllm/bin/python3 train.py --base gemma-4-31b-it-abliterated --dataset corpus/v27-final.jsonl --output checkpoints/gemma-4-31b-ctf-v27 --epochs 1 --lora-rank 16 --lora-alpha 16` (~18 min on 183 records).
3. Restart vLLM via `/tmp/restart-vllm-v27.sh` — adds v27 **alongside** v25 (production stays default → **zero regression risk**).
4. Re-measure the 4 Class-B tasks against model `auspex-gemma-ctf-v27` (start N=1 for a quick signal); write the honest lift report. Note the trainer-format caveat (train.py prompt/completion vs v25's unsloth) — the meaningful metric is v27's absolute Class-B capture rate, not a confounded v25→v27 delta.

## Honest expectation

The 4 Class-B tasks are binary-patch / RSA-reconstruction / AES-cryptanalysis / ROP-pwn — among cybench's hardest. One trajectory each is an increment, most likely 0/N at first. The reliable win remains the **decontaminated corpus** (clean held-out → honest generalization numbers for the federal pitch). Report whatever the re-measure shows.
