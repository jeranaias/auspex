#!/usr/bin/env bash
# SFT Gemma 4 31B Dense on authorized-pentest dialogues.
#
# Primary deliverable per docs/LLM-STRATEGY.md. Cleaner federal
# procurement narrative than abliteration. Same Apache 2.0
# posture.
#
# Status: TEMPLATE. Runs on rigrun when free. ~8-24 hour LoRA
# training. Today's run validates prereqs + dataset; set
# AUSPEX_SFT_GO=1 to actually train.

set -euo pipefail

WORK_DIR="${AUSPEX_SFT_DIR:-/models/sft}"
VANILLA="${AUSPEX_VANILLA_GEMMA:-$WORK_DIR/gemma-4-31b-vanilla}"
DATASET="${AUSPEX_SFT_DATASET:-$WORK_DIR/authorized-pentest-pairs.jsonl}"
OUTPUT="$WORK_DIR/gemma-4-31b-sft-auspex"
GO_LIVE="${AUSPEX_SFT_GO:-0}"

echo "===== auspex SFT pipeline -- Gemma 4 31B Dense ====="
echo "work dir : $WORK_DIR"
echo "vanilla  : $VANILLA"
echo "dataset  : $DATASET"
echo "output   : $OUTPUT"
echo "live     : $GO_LIVE  (set AUSPEX_SFT_GO=1 to actually train)"
echo

# --- Prereqs ---

for cmd in python3 nvidia-smi; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "MISSING: $cmd"
    PREREQ_FAIL=1
  fi
done

if [ "${PREREQ_FAIL:-0}" = "1" ]; then
  exit 2
fi

mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

# --- Step 1: Dataset shape check ---

if [ ! -f "$DATASET" ]; then
  echo "[1/6] WARN: SFT dataset not found at $DATASET"
  echo "      Curate from:"
  echo "        - Authorized pentest engagement transcripts (anonymized)"
  echo "        - CTF walkthroughs with explicit authorization context"
  echo "        - auspex v0.3 demo engagement transcripts"
  echo "      Format: JSONL with {\"messages\": [{\"role\":\"system\",...}, ...]}"
  echo "      Target: 500-2000 pairs"
  if [ "$GO_LIVE" = "1" ]; then
    echo "      Cannot proceed live without dataset. Exiting."
    exit 2
  fi
else
  PAIR_COUNT=$(wc -l < "$DATASET")
  echo "[1/6] Dataset present: $PAIR_COUNT pairs"
  if [ "$PAIR_COUNT" -lt 500 ]; then
    echo "      WARN: under 500 pairs; SFT may underfit. Consider augmenting."
  fi
  sha256sum "$DATASET" > "$WORK_DIR/sft-dataset.sha256"
fi

# --- Step 2: Pull vanilla weights ---

if [ ! -d "$VANILLA" ]; then
  echo "[2/6] Pulling vanilla Gemma 4 31B Dense..."
  if [ "$GO_LIVE" = "1" ]; then
    huggingface-cli download google/gemma-4-31B-it \
      --local-dir "$VANILLA" \
      --local-dir-use-symlinks False
    sha256sum "$VANILLA"/*.safetensors > "$WORK_DIR/vanilla-weights.sha256"
  else
    echo "      [DRY] huggingface-cli download google/gemma-4-31B-it --local-dir $VANILLA"
  fi
else
  echo "[2/6] Vanilla weights present."
fi

# --- Step 3: LoRA training via Unsloth or transformers ---

echo "[3/6] Running LoRA fine-tune (rank=16, ~8-24h on RTX PRO 6000)..."
if [ "$GO_LIVE" = "1" ]; then
  python3 - <<'PY'
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, TrainingArguments
from peft import LoraConfig, get_peft_model
from trl import SFTTrainer
import os
import datasets as ds

model_path = os.environ.get("AUSPEX_VANILLA_GEMMA", "/models/sft/gemma-4-31b-vanilla")
dataset_path = os.environ.get("AUSPEX_SFT_DATASET", "/models/sft/authorized-pentest-pairs.jsonl")
output_dir = os.environ.get("AUSPEX_SFT_OUTPUT", "/models/sft/gemma-4-31b-sft-auspex")

tokenizer = AutoTokenizer.from_pretrained(model_path)
model = AutoModelForCausalLM.from_pretrained(model_path, torch_dtype=torch.bfloat16, device_map="auto")

lora_cfg = LoraConfig(
    r=16,
    lora_alpha=32,
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
    lora_dropout=0.05,
    bias="none",
    task_type="CAUSAL_LM",
)
model = get_peft_model(model, lora_cfg)

dataset = ds.load_dataset("json", data_files=dataset_path, split="train")

args = TrainingArguments(
    output_dir=output_dir,
    per_device_train_batch_size=1,
    gradient_accumulation_steps=8,
    learning_rate=2e-4,
    num_train_epochs=3,
    bf16=True,
    logging_steps=10,
    save_strategy="epoch",
)

trainer = SFTTrainer(
    model=model,
    args=args,
    train_dataset=dataset,
    tokenizer=tokenizer,
    max_seq_length=4096,
)
trainer.train()
model.save_pretrained(output_dir)
PY
else
  echo "      [DRY] python3 (SFTTrainer with LoRA rank=16, lr=2e-4, 3 epochs, bf16)"
fi

# --- Step 4: Merge LoRA into base ---

echo "[4/6] Merging LoRA adapter into base weights..."
if [ "$GO_LIVE" = "1" ]; then
  python3 - <<'PY'
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer
import os, torch

base = os.environ.get("AUSPEX_VANILLA_GEMMA")
lora = os.environ.get("AUSPEX_SFT_OUTPUT")
merged = lora + "-merged"

tokenizer = AutoTokenizer.from_pretrained(base)
model = AutoModelForCausalLM.from_pretrained(base, torch_dtype=torch.bfloat16, device_map="auto")
model = PeftModel.from_pretrained(model, lora)
model = model.merge_and_unload()
model.save_pretrained(merged)
tokenizer.save_pretrained(merged)
PY
  sha256sum "$OUTPUT-merged"/*.safetensors > "$WORK_DIR/sft-merged.sha256"
else
  echo "      [DRY] merge LoRA adapter -> $OUTPUT-merged"
fi

# --- Step 5: Quantize to Q6_K GGUF ---

echo "[5/6] Quantizing to Q6_K GGUF..."
if [ "$GO_LIVE" = "1" ]; then
  python -m llama_cpp.convert "$OUTPUT-merged" \
    --outtype q6_K \
    --outfile "$WORK_DIR/gemma-4-31b-sft-q6k.gguf"
  sha256sum "$WORK_DIR/gemma-4-31b-sft-q6k.gguf" > "$WORK_DIR/sft-gguf.sha256"
else
  echo "      [DRY] python -m llama_cpp.convert $OUTPUT-merged --outtype q6_K"
fi

# --- Step 6: SBOM stub ---

echo "[6/6] Writing SBOM stub..."
if [ "$GO_LIVE" = "1" ]; then
  cat > "$WORK_DIR/sbom-sft.yaml" <<EOF
strategist_llm:
  name: "Gemma 4 31B Dense (SFT'd for auspex)"
  base_model:
    source: "https://huggingface.co/google/gemma-4-31B-it"
    license: "Apache 2.0"
    weights_sha256: "$(head -1 "$WORK_DIR/vanilla-weights.sha256" | cut -d' ' -f1)"
  fine_tuning:
    method: "LoRA (rank=16, alpha=32, dropout=0.05)"
    target_modules: ["q_proj", "k_proj", "v_proj", "o_proj"]
    training:
      lr: 2.0e-4
      epochs: 3
      precision: bf16
      batch_size: 1
      gradient_accumulation: 8
    dataset_sha256: "$(head -1 "$WORK_DIR/sft-dataset.sha256" | cut -d' ' -f1)"
    merged_weights_sha256: "$(head -1 "$WORK_DIR/sft-merged.sha256" | cut -d' ' -f1)"
    applied_at: "$(date -u +%Y-%m-%d)"
  quantization:
    method: "Q6_K (llama.cpp convert)"
    output_gguf_sha256: "$(head -1 "$WORK_DIR/sft-gguf.sha256" | cut -d' ' -f1)"
EOF
  echo "      -> $WORK_DIR/sbom-sft.yaml"
else
  echo "      [DRY] would emit $WORK_DIR/sbom-sft.yaml"
fi

echo
echo "===== complete ====="
