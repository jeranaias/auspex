#!/usr/bin/env bash
# auspex v21 LoRA SFT via Unsloth — Gemma 4 31B + QLoRA + xformers fallback
set -euo pipefail

export BASE_MODEL="/data/rigrun/models/gemma-4-31b-it-abliterated"
export CORPUS_PATH="${CORPUS_PATH:-/data/rigrun/auspex/python/sft/corpus/v21.jsonl}"
export OUTPUT_DIR="${OUTPUT_DIR:-/data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-v21}"
export NUM_EPOCHS=2
export MICRO_BS=1
export GRAD_ACCUM=16
export LR=1e-4
export WARMUP_RATIO=0.03
export MAX_SEQ_LEN=4096
export WEIGHT_DECAY=0.0
export LR_SCHEDULE=cosine
export LORA_R=32
export LORA_ALPHA=32
export LORA_DROPOUT=0.05
export USE_RSLORA=1
export LOGGING_STEPS=1
export SAVE_STEPS=8
export EVAL_STEPS=0
export TRANSFORMERS_SEED=42
export PYTORCH_ALLOC_CONF=expandable_segments:True

mkdir -p "$OUTPUT_DIR/logs"

echo "=== auspex v21 unsloth LoRA SFT ==="
echo "base_model:        $BASE_MODEL"
echo "corpus:            $CORPUS_PATH"
echo "output_dir:        $OUTPUT_DIR"
echo "epochs:            $NUM_EPOCHS  micro_bs/accum: $MICRO_BS/$GRAD_ACCUM"
echo "lr:                $LR  max_seq: $MAX_SEQ_LEN"
echo "lora:              r=$LORA_R alpha=$LORA_ALPHA dropout=$LORA_DROPOUT"
echo

/opt/rigrun-vllm/bin/python3 - <<'PYEOF' 2>&1 | tee "$OUTPUT_DIR/logs/train.log"
import os, json
from unsloth import FastModel

BASE = os.environ["BASE_MODEL"]
CORPUS = os.environ["CORPUS_PATH"]
OUT = os.environ["OUTPUT_DIR"]
NUM_EPOCHS = int(os.environ["NUM_EPOCHS"])
MICRO_BS = int(os.environ["MICRO_BS"])
GRAD_ACCUM = int(os.environ["GRAD_ACCUM"])
LR = float(os.environ["LR"])
WARMUP_RATIO = float(os.environ["WARMUP_RATIO"])
MAX_SEQ = int(os.environ["MAX_SEQ_LEN"])
LORA_R = int(os.environ["LORA_R"])
LORA_ALPHA = int(os.environ["LORA_ALPHA"])
LORA_DROPOUT = float(os.environ["LORA_DROPOUT"])

print(f"loading base model via unsloth FastModel: {BASE}", flush=True)
model, tokenizer = FastModel.from_pretrained(
    model_name=BASE,
    max_seq_length=MAX_SEQ,
    dtype=None,        # let unsloth pick
    load_in_4bit=True,  # QLoRA
    full_finetuning=False,
)

print("applying LoRA via unsloth FastModel.get_peft_model", flush=True)
model = FastModel.get_peft_model(
    model,
    r=LORA_R,
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                    "gate_proj", "up_proj", "down_proj"],
    lora_alpha=LORA_ALPHA,
    lora_dropout=LORA_DROPOUT,
    bias="none",
    use_gradient_checkpointing="unsloth",
    random_state=int(os.environ.get("TRANSFORMERS_SEED", "42")),
    use_rslora=bool(int(os.environ["USE_RSLORA"])),
)

# Load corpus -- ShareGPT records (system + conversations)
print(f"loading corpus: {CORPUS}", flush=True)
records = [json.loads(line) for line in open(CORPUS)]
print(f"loaded {len(records)} records", flush=True)

# Render each record into chat-template text
_ROLE_MAP = {"user": "user", "human": "user", "gpt": "assistant", "assistant": "assistant", "system": "system"}

def render(rec):
    msgs = []
    if rec.get("system"):
        msgs.append({"role": "system", "content": rec["system"]})
    for turn in rec.get("conversations", []):
        # ShareGPT format: {from, value}
        role = _ROLE_MAP.get(turn.get("from", "user"), "user")
        msgs.append({"role": role, "content": turn.get("value", "")})
    return tokenizer.apply_chat_template(msgs, tokenize=False, add_generation_prompt=False)

texts = [render(r) for r in records]
print(f"rendered {len(texts)} texts; first len={len(texts[0])}", flush=True)

from datasets import Dataset
ds = Dataset.from_dict({"text": texts})

from trl import SFTConfig, SFTTrainer

train_args = SFTConfig(
    output_dir=OUT,
    num_train_epochs=NUM_EPOCHS,
    per_device_train_batch_size=MICRO_BS,
    gradient_accumulation_steps=GRAD_ACCUM,
    learning_rate=LR,
    weight_decay=0.0,
    lr_scheduler_type="cosine",
    warmup_ratio=WARMUP_RATIO,
    bf16=True,
    tf32=True,
    optim="adamw_8bit",
    logging_steps=1,
    save_steps=8,
    save_total_limit=3,
    save_strategy="steps",
    report_to=[],
    max_grad_norm=1.0,
    seed=42,
    max_length=MAX_SEQ,
    packing=False,
    dataset_text_field="text",
)

trainer = SFTTrainer(
    model=model,
    args=train_args,
    train_dataset=ds,
    processing_class=tokenizer,
)

print("starting training (unsloth)...", flush=True)
trainer.train()

print("saving LoRA adapter", flush=True)
model.save_pretrained(OUT)
tokenizer.save_pretrained(OUT)

print("DONE", flush=True)
PYEOF
