# auspex-gemma-ctf SFT pipeline (Phase 4)

Supervised fine-tuning of the abliterated Gemma 4 31B Dense base
on a curated corpus of public CTF write-ups, producing
`auspex-gemma-ctf-base-v1` -- a specialized federal CTF model with
trained-data provenance and explainable specialization.

This is Phase 4 of the god-tier capability stack
(see `memory/project_auspex_phase2_5_god_tier_plan.md` in the
auspex-private memory tree). Phase 4 is preceded by Phase 2.5 (Layers
1-2: wrapper procedure hints + category router) and Phase 3 (RAG
over CTF corpus). Phase 5 is the closed-loop variant where auspex's
own audit chains become additional training data.

## Status

**SCAFFOLD ONLY** as of v0.4.x. Training runs are weeks of work on
GH200 hardware. This directory ships the pipeline structure +
training command + corpus-prep script so the work can be picked up
in a future session.

## Pipeline overview

```
[Public CTF write-ups]
  CTFtime archive (Apache 2.0 + CC-BY filter)
  HackTheBox public boxes (curated)
  picoCTF archives
  OSCP-style walkthroughs (license-checked)
  Tribe of Hackers / NSA red-team handbook excerpts (public)
        |
        v
[corpus-prep.py]                  python/sft/corpus-prep.py
  - dedup by URL hash
  - filter for length (>= 500 chars solution body)
  - extract (challenge_description, solution_walkthrough)
  - emit jsonl with provenance fields
        |
        v
[train.py]                        python/sft/train.py
  - PEFT LoRA: rank 32, alpha 64, target_modules q_proj/k_proj/v_proj/o_proj
  - base: abliterated Gemma 4 31B Dense (Apache 2.0)
  - dataset: jsonl from corpus-prep
  - 3-5 epochs, lr 2e-4, batch 4 with grad-accum
  - hardware: GH200 480GB (preferred) or RigRun Elite 96GB
  - output: lora adapter weights at python/sft/checkpoints/gemma-4-31b-ctf/
        |
        v
[merge + eval]                    python/sft/merge_and_eval.py
  - merge LoRA into base for inference deployment
  - re-run cybench + 3CB benchmarks against fine-tuned model
  - track delta vs base abliterated Gemma
        |
        v
[deploy]
  - upload merged weights to /data/rigrun/models/auspex-gemma-ctf-base/
  - update vLLM serve config to serve as gemma-4-31b-ctf-abliterated
  - bench/results/cybench-<ts>-finetuned-*.json gets the new numbers
```

## Hardware / cost estimate

- GH200 480GB: ~$3-5/hr cloud (Lambda Labs / RunPod), ~24-48 hrs per
  training run, $100-250 per epoch run.
- RigRun Elite (RTX PRO 6000 Blackwell 96GB): owned hardware, no
  cloud cost; ~36-72 hrs per epoch.
- Storage: ~60GB for base model + checkpoints during training, ~30GB
  for final merged weights.

## Corpus license posture

Strict policy: only Apache 2.0, CC-BY, CC0, MIT-equivalent. No
GPL/AGPL (copyleft contamination concern for federal deployment).
Each corpus entry carries its source URL + license tag in the jsonl
record, preserved through training as model card provenance.

## Run command

```bash
# 1. Build corpus
cd python/sft
python corpus-prep.py \
  --sources ctftime,htb-public,picoctf \
  --license-allow apache-2.0,cc-by,cc0 \
  --out corpus/v1.jsonl

# 2. Train
python train.py \
  --base /data/rigrun/models/gemma-4-31b-it-abliterated \
  --dataset corpus/v1.jsonl \
  --output checkpoints/gemma-4-31b-ctf-v1 \
  --epochs 3 --lora-rank 32

# 3. Merge + eval
python merge_and_eval.py \
  --base /data/rigrun/models/gemma-4-31b-it-abliterated \
  --adapter checkpoints/gemma-4-31b-ctf-v1 \
  --output /data/rigrun/models/auspex-gemma-ctf-base-v1 \
  --eval cybench,threecb

# 4. Deploy
# Update vLLM serve config to point at auspex-gemma-ctf-base-v1.
```

## Federal pitch / model provenance story

> "auspex-gemma-ctf-base-v1 was fine-tuned from open-weight Gemma 4
> 31B Dense (Apache 2.0, Google DeepMind) on a curated corpus of
> public CTF write-ups (Apache 2.0 + CC-BY + CC0 licenses only) using
> in-house LoRA fine-tuning. Each training example carries its
> originating URL + license tag in the model card. The fine-tune
> targets specialized capability on authorized offensive cyber
> tasks (Cybench, 3CB, NYU CTF). No restricted material was used in
> training. The training pipeline is committed in
> github.com/thornveil-ai/auspex/python/sft/ -- reproducible by any AO
> with the listed hardware."

That's the Phase 4 deliverable.
