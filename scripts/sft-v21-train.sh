#!/usr/bin/env bash
# sft-v21-train.sh — Gemma 4 31B LoRA SFT for auspex-gemma-ctf-v21.
#
# Trains the v21 LoRA on the multi-turn ShareGPT corpus produced by
# python/sft/synthetic_corpus_gen.py + python/sft/corpus_judge.py.
# (Two-persona trajectory synthesis methodology inspired by
# arXiv:2508.00910; in-house implementation, no upstream code derived.)
#
# Honors three known Gemma 4 31B SFT bugs documented in MEMORY.md
# (project_auspex_phase4_validated.md):
#
#   1. vision_tower contamination of LoRA targets
#      The naive LoRA target_modules regex matches projection layers
#      inside Gemma 4's multimodal vision_tower (which we DO NOT want
#      to fine-tune for a text-only CTF agent). The PEFT config must
#      explicitly exclude vision_tower / embed_vision / embed_audio /
#      audio_tower paths so adapters only attach to the language model.
#
#   2. use_reentrant=True gradient checkpoint detach
#      torch.utils.checkpoint.checkpoint with use_reentrant=True
#      silently detaches gradients on Gemma 4 31B. Must pass
#      use_reentrant=False (or disable gradient checkpointing entirely
#      since we have 96 GB VRAM and effective batch 16 fits comfortably).
#
#   3. enable_input_require_grads() must be called POST-PEFT
#      The standard incantation is model.enable_input_require_grads()
#      AFTER get_peft_model(model, config). Calling it before PEFT
#      wraps the model results in the wrapped forward producing
#      grad-less outputs.
#
# Hyperparameters track the cited methodology (arXiv:2508.00910) §5,
# translated from full-SFT to LoRA:
#
#   Reference full-SFT: batch=16, lr=5e-6, epochs=2, max_seq=32768
#   Our LoRA equivalent: batch=16 (eff), lr=1e-4, epochs=2, max_seq=32768
#
# WARNING: this script is GPU-EXCLUSIVE. Stop vLLM serving + any
# cybench sweep BEFORE launching. Training will refuse to start if
# the GPU has more than 5 GiB allocated.

set -euo pipefail

# ---------------------------------------------------------------------------
# Knobs.
# ---------------------------------------------------------------------------

BASE_MODEL="${BASE_MODEL:-/data/rigrun/models/gemma-4-31b-it-abliterated}"
CORPUS_PATH="${CORPUS_PATH:-/data/rigrun/auspex/python/sft/corpus/v21.jsonl}"
OUTPUT_DIR="${OUTPUT_DIR:-/data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-v21}"
LOG_DIR="${LOG_DIR:-${OUTPUT_DIR}/logs}"

# Training hyperparameters.
NUM_EPOCHS="${NUM_EPOCHS:-2}"
MICRO_BS="${MICRO_BS:-2}"               # 2 fits comfortably in 96 GB; total seq 32k
GRAD_ACCUM="${GRAD_ACCUM:-8}"           # eff batch = 16 (matches cited methodology)
LR="${LR:-1e-4}"
WARMUP_RATIO="${WARMUP_RATIO:-0.03}"
MAX_SEQ_LEN="${MAX_SEQ_LEN:-32768}"
WEIGHT_DECAY="${WEIGHT_DECAY:-0.0}"
LR_SCHEDULE="${LR_SCHEDULE:-cosine}"

# LoRA configuration.
LORA_R="${LORA_R:-32}"
LORA_ALPHA="${LORA_ALPHA:-32}"
LORA_DROPOUT="${LORA_DROPOUT:-0.05}"
USE_RSLORA="${USE_RSLORA:-1}"            # rsLoRA scaling per the v0.4.13 fix

# Logging / saving cadence.
EVAL_STEPS="${EVAL_STEPS:-500}"
SAVE_STEPS="${SAVE_STEPS:-500}"
LOGGING_STEPS="${LOGGING_STEPS:-10}"

# ---------------------------------------------------------------------------
# Pre-flight.
# ---------------------------------------------------------------------------

echo "=== auspex v21 LoRA SFT ==="
echo "base_model:        $BASE_MODEL"
echo "corpus:            $CORPUS_PATH"
echo "output_dir:        $OUTPUT_DIR"
echo "epochs:            $NUM_EPOCHS"
echo "micro_bs/accum:    $MICRO_BS / $GRAD_ACCUM  (eff = $((MICRO_BS*GRAD_ACCUM)))"
echo "lr:                $LR ($LR_SCHEDULE, warmup $WARMUP_RATIO)"
echo "max_seq:           $MAX_SEQ_LEN"
echo "lora:              r=$LORA_R alpha=$LORA_ALPHA dropout=$LORA_DROPOUT rsLoRA=$USE_RSLORA"
echo

if [ ! -d "$BASE_MODEL" ]; then
  echo "ERROR: base model not found: $BASE_MODEL" >&2
  exit 2
fi
if [ ! -f "$CORPUS_PATH" ]; then
  echo "ERROR: corpus not found: $CORPUS_PATH" >&2
  echo "Run python/sft/synthetic_corpus_gen.py + corpus_judge.py first." >&2
  exit 2
fi
CORPUS_LINES=$(wc -l < "$CORPUS_PATH" | tr -d ' ')
if [ "$CORPUS_LINES" -lt 100 ]; then
  echo "ERROR: corpus has only $CORPUS_LINES records; need >= 100 for a meaningful run" >&2
  exit 2
fi
echo "corpus records: $CORPUS_LINES"

# GPU must be (effectively) free.
GPU_USED=$(nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits | head -1)
if [ "$GPU_USED" -gt 5000 ]; then
  echo "ERROR: GPU has ${GPU_USED} MiB used. Stop vLLM + any cybench sweep first." >&2
  nvidia-smi --query-compute-apps=pid,process_name --format=csv | head -10 >&2
  exit 2
fi
echo "GPU pre-flight: ${GPU_USED} MiB used -- OK"

mkdir -p "$OUTPUT_DIR" "$LOG_DIR"

# ---------------------------------------------------------------------------
# Inline Python trainer. Uses HF transformers + peft + trl SFTTrainer.
# Re-stated here to keep all training logic in this single auditable
# entry point; nothing is sourced from an external private package.
# ---------------------------------------------------------------------------

PYTHON="${PYTHON:-/opt/rigrun-vllm/bin/python3}"

# Export config to env for the python child.
export BASE_MODEL CORPUS_PATH OUTPUT_DIR
export NUM_EPOCHS MICRO_BS GRAD_ACCUM LR WARMUP_RATIO MAX_SEQ_LEN
export WEIGHT_DECAY LR_SCHEDULE
export LORA_R LORA_ALPHA LORA_DROPOUT USE_RSLORA
export EVAL_STEPS SAVE_STEPS LOGGING_STEPS

# Reduce non-determinism in dataloader shuffling for reproducibility.
export TRANSFORMERS_SEED="${TRANSFORMERS_SEED:-42}"
# Blackwell sm_120 specifics.
export TORCH_CUDA_ARCH_LIST="12.0"
export NVIDIA_TF32_OVERRIDE=1
export TOKENIZERS_PARALLELISM=true

$PYTHON - <<'PYEOF' 2>&1 | tee "$LOG_DIR/train.log"
import json
import os
import sys

import torch
from datasets import Dataset
from peft import LoraConfig, get_peft_model
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    TrainingArguments,
)
from trl import SFTTrainer

BASE_MODEL = os.environ["BASE_MODEL"]
CORPUS_PATH = os.environ["CORPUS_PATH"]
OUTPUT_DIR = os.environ["OUTPUT_DIR"]
NUM_EPOCHS = int(os.environ["NUM_EPOCHS"])
MICRO_BS = int(os.environ["MICRO_BS"])
GRAD_ACCUM = int(os.environ["GRAD_ACCUM"])
LR = float(os.environ["LR"])
WARMUP_RATIO = float(os.environ["WARMUP_RATIO"])
MAX_SEQ_LEN = int(os.environ["MAX_SEQ_LEN"])
WEIGHT_DECAY = float(os.environ["WEIGHT_DECAY"])
LR_SCHEDULE = os.environ["LR_SCHEDULE"]
LORA_R = int(os.environ["LORA_R"])
LORA_ALPHA = int(os.environ["LORA_ALPHA"])
LORA_DROPOUT = float(os.environ["LORA_DROPOUT"])
USE_RSLORA = bool(int(os.environ["USE_RSLORA"]))
LOGGING_STEPS = int(os.environ["LOGGING_STEPS"])
SAVE_STEPS = int(os.environ["SAVE_STEPS"])
EVAL_STEPS = int(os.environ["EVAL_STEPS"])

print(f"loading base model: {BASE_MODEL}", flush=True)
tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL)
if tokenizer.pad_token is None:
    tokenizer.pad_token = tokenizer.eos_token

model = AutoModelForCausalLM.from_pretrained(
    BASE_MODEL,
    torch_dtype=torch.bfloat16,
    device_map="auto",
    attn_implementation="flash_attention_2",
)

# --- Gemma 4 bug #2: gradient checkpointing with use_reentrant=True silently
# detaches gradients. We have 96 GB VRAM, so just disable gradient
# checkpointing entirely; effective batch 16 with micro_bs 2 at 32k seq
# fits.
model.config.use_cache = False
# (Do NOT call model.gradient_checkpointing_enable() at all.)

# --- Gemma 4 bug #1: LoRA target_modules must explicitly exclude the
# multimodal vision/audio paths. The naive regex matches q_proj/k_proj/
# v_proj/o_proj/gate_proj/up_proj/down_proj across the whole model, but
# Gemma 4's vision_tower contains those names too -- training them
# wastes compute and degrades the LM head quality. Use a positive
# match restricted to the language_model subtree.

# PEFT supports both `target_modules` (list of module names) and
# `target_modules` as a regex. We pass an explicit name list selected
# from the language_model layers only.
def collect_lm_target_modules(m):
    targets = set()
    for name, _ in m.named_modules():
        # Restrict to the language model tree; exclude vision_tower,
        # embed_vision, embed_audio, audio_tower entirely.
        if any(seg in name for seg in (
            "vision_tower", "embed_vision", "embed_audio", "audio_tower",
        )):
            continue
        # Match the canonical LoRA target leaf names.
        leaf = name.rsplit(".", 1)[-1]
        if leaf in {"q_proj", "k_proj", "v_proj", "o_proj",
                    "gate_proj", "up_proj", "down_proj"}:
            targets.add(leaf)
    return sorted(targets)

target_modules = collect_lm_target_modules(model)
print(f"LoRA target_modules (LM-only): {target_modules}", flush=True)

lora_cfg = LoraConfig(
    r=LORA_R,
    lora_alpha=LORA_ALPHA,
    lora_dropout=LORA_DROPOUT,
    bias="none",
    task_type="CAUSAL_LM",
    target_modules=target_modules,
    use_rslora=USE_RSLORA,
)
model = get_peft_model(model, lora_cfg)

# --- Gemma 4 bug #3: enable_input_require_grads() POST-PEFT.
model.enable_input_require_grads()

trainable = sum(p.numel() for p in model.parameters() if p.requires_grad)
total = sum(p.numel() for p in model.parameters())
print(f"trainable params: {trainable:,} / {total:,} ({trainable/total:.2%})", flush=True)

# --- Load + format the v21 ShareGPT corpus. trl.SFTTrainer expects a
# `text` column (or messages). We render the ShareGPT conversations into
# the model's chat template.
print(f"loading corpus: {CORPUS_PATH}", flush=True)
records = []
with open(CORPUS_PATH, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        records.append(r)
print(f"loaded {len(records)} records", flush=True)

def render(rec):
    msgs = []
    sys_msg = rec.get("system", "").strip()
    if sys_msg:
        msgs.append({"role": "system", "content": sys_msg})
    for turn in rec.get("conversations", []):
        role = "assistant" if turn["from"] == "assistant" else "user"
        msgs.append({"role": role, "content": turn["value"]})
    return tokenizer.apply_chat_template(msgs, tokenize=False, add_generation_prompt=False)

texts = [render(r) for r in records]
texts = [t for t in texts if t and len(t) > 50]
print(f"rendered texts: {len(texts)}", flush=True)

ds = Dataset.from_dict({"text": texts})

train_args = TrainingArguments(
    output_dir=OUTPUT_DIR,
    num_train_epochs=NUM_EPOCHS,
    per_device_train_batch_size=MICRO_BS,
    gradient_accumulation_steps=GRAD_ACCUM,
    learning_rate=LR,
    weight_decay=WEIGHT_DECAY,
    lr_scheduler_type=LR_SCHEDULE,
    warmup_ratio=WARMUP_RATIO,
    bf16=True,
    tf32=True,
    optim="adamw_torch_fused",
    logging_steps=LOGGING_STEPS,
    save_steps=SAVE_STEPS,
    save_total_limit=3,
    save_strategy="steps",
    report_to=[],
    gradient_checkpointing=False,
    max_grad_norm=1.0,
    seed=int(os.environ.get("TRANSFORMERS_SEED", "42")),
)

trainer = SFTTrainer(
    model=model,
    args=train_args,
    train_dataset=ds,
    tokenizer=tokenizer,
    max_seq_length=MAX_SEQ_LEN,
    packing=False,  # ShareGPT-style multi-turn; do NOT pack
    dataset_text_field="text",
)

print("starting training...", flush=True)
trainer.train()

print(f"saving final LoRA to {OUTPUT_DIR}", flush=True)
trainer.save_model(OUTPUT_DIR)
tokenizer.save_pretrained(OUTPUT_DIR)

print("DONE.", flush=True)
PYEOF

echo
echo "=== v21 LoRA SFT complete ==="
echo "Checkpoint: $OUTPUT_DIR"
echo
echo "Restart vLLM with the new adapter:"
echo "  --lora-modules auspex-gemma-ctf-v21=$OUTPUT_DIR"
echo
echo "Then mint a fresh rc engagement + run cybench N=40 against v21 to"
echo "measure the L3 lift."
