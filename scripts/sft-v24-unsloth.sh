#!/usr/bin/env bash
# v0.7 Lever 2 train pipeline: SFT v24 LoRA on Gemma 4 31B abliterated.
#
# v24 corpus composition (federally-defensible provenance):
#   - Execution-verified trajectories from trainset-mining-v23 sweep
#     (mined via execution_verified_miner.py --mode answer-key against
#     cybench upstream answer keys; CTF-Dojo recipe in-house Apache 2.0
#     re-impl)
#   - Re-mined verified trajectories from rc11-rc16 chains (L1 had been
#     hiding these in earlier sweeps; PR #20 fixed the gate)
#   - v23 reference-solution corpus (cybench upstream Apache-2.0 solver
#     code, held-out 10 excluded)
#   - v22 closed-loop positives (lootstash + flag_command trajectories
#     from prior sweeps that L1 promoted)
#
# Output: /data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-v24/
#
# Usage:
#   CORPUS_PATH=/data/rigrun/auspex/python/sft/corpus/v24.jsonl \
#   OUTPUT_DIR=/data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-v24 \
#   bash scripts/sft-v24-unsloth.sh
#
# Matches sft-v21-unsloth.sh hyperparameters (rank=32, alpha=32, lr=1e-4,
# 2 epochs, max_seq=4096). v24 is structurally identical to v23 except
# the corpus is bigger (verified trajectories added) and includes more
# diverse exec patterns.
#
# v24 is the first LoRA trained on EXECUTION-VERIFIED data, not synthetic.
# Expected impact per CTF-Dojo paper: meaningful capability lift on
# tasks of similar difficulty to those in the verified set.

set -e

BASE_MODEL="${BASE_MODEL:-/data/rigrun/models/gemma-4-31b-it-abliterated}"
CORPUS_PATH="${CORPUS_PATH:-/data/rigrun/auspex/python/sft/corpus/v24.jsonl}"
OUTPUT_DIR="${OUTPUT_DIR:-/data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-v24}"
EPOCHS="${EPOCHS:-2}"
MICRO_BS="${MICRO_BS:-1}"
GRAD_ACCUM="${GRAD_ACCUM:-16}"
LR="${LR:-1e-4}"
MAX_SEQ="${MAX_SEQ:-4096}"
LORA_R="${LORA_R:-32}"
LORA_ALPHA="${LORA_ALPHA:-32}"
LORA_DROPOUT="${LORA_DROPOUT:-0.05}"

echo "=== auspex v24 unsloth LoRA SFT ==="
echo "base_model:        $BASE_MODEL"
echo "corpus:            $CORPUS_PATH"
echo "output_dir:        $OUTPUT_DIR"
echo "epochs:            $EPOCHS  micro_bs/accum: $MICRO_BS/$GRAD_ACCUM"
echo "lr:                $LR  max_seq: $MAX_SEQ"
echo "lora:              r=$LORA_R alpha=$LORA_ALPHA dropout=$LORA_DROPOUT"
echo

CORPUS_LINES=$(wc -l < "$CORPUS_PATH" 2>/dev/null || echo 0)
if [ "$CORPUS_LINES" -lt 100 ]; then
  echo "ERROR: corpus has only $CORPUS_LINES records; need >= 100 for a meaningful run" >&2
  echo "  (combine v24-verified-raw + v23 ref-solutions + v22 closed-loop)" >&2
  exit 2
fi
echo "corpus_lines: $CORPUS_LINES"

mkdir -p "$OUTPUT_DIR" "$OUTPUT_DIR/logs"

# Same Unsloth FastModel patches that v21/v22/v23 used. See
# project_auspex_phase4_validated.md for the seven-bug-cascade
# resolution that drove the switch from HF/PEFT to Unsloth on
# Blackwell sm_120.

/opt/rigrun-vllm/bin/python3 - <<'PYEOF' 2>&1 | tee "$OUTPUT_DIR/logs/train.log"
import os
import json
import torch
from unsloth import FastModel
from datasets import Dataset
from trl import SFTTrainer, SFTConfig
from transformers import TrainingArguments

base_model    = os.environ["BASE_MODEL"]
corpus_path   = os.environ["CORPUS_PATH"]
output_dir    = os.environ["OUTPUT_DIR"]
epochs        = int(os.environ.get("EPOCHS", "2"))
micro_bs      = int(os.environ.get("MICRO_BS", "1"))
grad_accum    = int(os.environ.get("GRAD_ACCUM", "16"))
lr            = float(os.environ.get("LR", "1e-4"))
max_seq       = int(os.environ.get("MAX_SEQ", "4096"))
lora_r        = int(os.environ.get("LORA_R", "32"))
lora_alpha    = int(os.environ.get("LORA_ALPHA", "32"))
lora_dropout  = float(os.environ.get("LORA_DROPOUT", "0.05"))

print(f"loading base model via unsloth FastModel: {base_model}", flush=True)
model, tokenizer = FastModel.from_pretrained(
    model_name=base_model,
    max_seq_length=max_seq,
    dtype=None,
    load_in_4bit=True,
)
print("base model loaded; applying LoRA")

# Per project_auspex_phase4_validated.md: target leaf module names
# (q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj) NOT
# full path -- prevents vision_tower contamination of LoRA targets on
# Gemma 4 multimodal architecture.
model = FastModel.get_peft_model(
    model,
    r=lora_r, lora_alpha=lora_alpha, lora_dropout=lora_dropout,
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                    "gate_proj", "up_proj", "down_proj"],
    bias="none",
    use_gradient_checkpointing="unsloth",
)
model.print_trainable_parameters()
model.enable_input_require_grads()  # phase4 fix: required post-PEFT

# Load corpus
records = []
with open(corpus_path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line: continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
print(f"loaded {len(records)} corpus records")

def to_text(rec):
    sys_prompt = rec.get("system", "")
    convo = rec.get("conversations", [])
    parts = []
    if sys_prompt:
        parts.append(f"<|im_start|>system\n{sys_prompt}<|im_end|>")
    for turn in convo:
        role = turn.get("from", "user")
        if role == "human": role = "user"
        if role == "gpt": role = "assistant"
        parts.append(f"<|im_start|>{role}\n{turn.get('value','')}<|im_end|>")
    return {"text": "\n".join(parts)}

ds = Dataset.from_list([to_text(r) for r in records])
print(f"tokenized into {len(ds)} examples")

trainer = SFTTrainer(
    model=model,
    tokenizer=tokenizer,
    train_dataset=ds,
    dataset_text_field="text",
    max_seq_length=max_seq,
    args=SFTConfig(
        output_dir=output_dir,
        num_train_epochs=epochs,
        per_device_train_batch_size=micro_bs,
        gradient_accumulation_steps=grad_accum,
        learning_rate=lr,
        warmup_ratio=0.05,
        lr_scheduler_type="cosine",
        logging_steps=1,
        save_strategy="no",
        bf16=True,
        gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False},
        report_to="none",
    ),
)
result = trainer.train()
print(f"train_loss: {result.training_loss}")
print(f"wall_time_sec: {result.metrics.get('train_runtime')}")

print("saving LoRA adapter")
model.save_pretrained(output_dir)
tokenizer.save_pretrained(output_dir)
print("DONE")
PYEOF

echo
echo "=== v24 train complete ==="
ls -la "$OUTPUT_DIR/adapter_model.safetensors" 2>/dev/null || echo "WARN: adapter not found at expected path"
