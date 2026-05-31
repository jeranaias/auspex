#!/usr/bin/env python3
"""train_ad_authcomplete.py -- v0.4.30 AD auth-completion LoRA.

Why a dedicated script (not sft-v25-unsloth.sh or train.py):
  - sft-v25 reads the ShareGPT {system, conversations} schema and bakes ChatML
    <|im_start|> wrappers into the text. Our corpus is {prompt, completion} and
    -- decisively -- auspex talks to vLLM via /v1/chat/completions, so vLLM
    applies the model's OWN Gemma chat template server-side. Training with
    ChatML wrappers is a train/inference format mismatch.
  - train.py reads {prompt, completion} but uses plain HF/PEFT (not the proven
    Unsloth Blackwell sm_120 path) and an Alpaca "### Solution:" format, also a
    mismatch.

This script formats each record with tokenizer.apply_chat_template (the EXACT
Gemma format the model sees at inference), on the Unsloth FastModel loader that
is known to train on this RTX PRO 6000 Blackwell box, reproducing the v19
champion's target set (attn + MLP on language_model layers, r=16 alpha=16).

Dry-run (no GPU) to validate formatting:
    DRY_RUN=1 python3 train_ad_authcomplete.py
Full run (GPU-exclusive; pause vLLM first):
    python3 train_ad_authcomplete.py
"""

import json
import os

BASE_MODEL = os.environ.get("BASE_MODEL", "/data/rigrun/models/gemma-4-31b-it-abliterated")
CORPUS_PATH = os.environ.get("CORPUS_PATH", "/data/rigrun/auspex/python/sft/corpus/v0430-ad-authcomplete.jsonl")
OUTPUT_DIR = os.environ.get("OUTPUT_DIR", "/data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-authcomplete-v1")
EPOCHS = int(os.environ.get("EPOCHS", "1"))
LR = float(os.environ.get("LR", "2e-5"))
LORA_R = int(os.environ.get("LORA_R", "16"))
LORA_ALPHA = int(os.environ.get("LORA_ALPHA", "16"))
MAX_SEQ = int(os.environ.get("MAX_SEQ", "4096"))
DRY_RUN = os.environ.get("DRY_RUN", "") == "1"


def load_records(path):
    recs = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            recs.append(json.loads(line))
    return recs


def build_dataset(records, tokenizer):
    """Format with the model's OWN chat template -- matches /v1/chat/completions
    inference exactly. Skips records that produce empty text (and reports)."""
    texts, skipped = [], 0
    for r in records:
        prompt = (r.get("prompt") or "").strip()
        completion = (r.get("completion") or "").strip()
        if not prompt or not completion:
            skipped += 1
            continue
        messages = [
            {"role": "user", "content": prompt},
            {"role": "assistant", "content": completion},
        ]
        text = tokenizer.apply_chat_template(messages, tokenize=False)
        if not text:
            skipped += 1
            continue
        texts.append({"text": text})
    return texts, skipped


def main():
    records = load_records(CORPUS_PATH)
    print(f"loaded {len(records)} records from {CORPUS_PATH}")

    if DRY_RUN:
        # CPU-only formatting validation -- no model weights, no GPU.
        from transformers import AutoTokenizer
        tok = AutoTokenizer.from_pretrained(BASE_MODEL)
        texts, skipped = build_dataset(records, tok)
        print(f"formatted {len(texts)} examples, skipped {skipped}")
        assert skipped == 0, f"{skipped} records produced empty text -- fix corpus"
        assert all(t["text"] for t in texts), "empty text found"
        print("--- sample formatted text (first 600 chars) ---")
        print(texts[0]["text"][:600])
        print("--- DRY RUN OK: every record formats to non-empty Gemma chat text ---")
        return

    import torch  # noqa: F401
    from unsloth import FastModel
    from datasets import Dataset
    from trl import SFTTrainer, SFTConfig

    print(f"loading base via Unsloth FastModel: {BASE_MODEL}")
    model, tokenizer = FastModel.from_pretrained(
        model_name=BASE_MODEL, max_seq_length=MAX_SEQ, dtype=None, load_in_4bit=True,
    )
    # Gemma 4 is multimodal: passing leaf names q_proj..down_proj as
    # target_modules matches vision_tower.*.q_proj too, contaminating the
    # adapter with vision_tower weights that vLLM's LoRA path REJECTS at load
    # (engine-core crash). The phase4 fix: use Unsloth's semantic flags to
    # restrict LoRA to LANGUAGE attention+MLP only -- reproduces v19's target
    # set (attn q/k/v/o + MLP gate/up/down on language_model layers) without
    # touching the vision tower.
    model = FastModel.get_peft_model(
        model, r=LORA_R, lora_alpha=LORA_ALPHA, lora_dropout=0.05,
        finetune_vision_layers=False,
        finetune_language_layers=True,
        finetune_attention_modules=True,
        finetune_mlp_modules=True,
        bias="none", use_gradient_checkpointing="unsloth",
    )
    model.print_trainable_parameters()
    model.enable_input_require_grads()  # phase4 fix: required post-PEFT

    texts, skipped = build_dataset(records, tokenizer)
    print(f"formatted {len(texts)} examples, skipped {skipped}")
    assert skipped == 0, f"{skipped} records produced empty text"
    ds = Dataset.from_list(texts)

    trainer = SFTTrainer(
        model=model, tokenizer=tokenizer, train_dataset=ds,
        args=SFTConfig(
            output_dir=OUTPUT_DIR, num_train_epochs=EPOCHS,
            per_device_train_batch_size=1, gradient_accumulation_steps=16,
            learning_rate=LR, max_seq_length=MAX_SEQ, warmup_steps=10,
            logging_steps=5, save_strategy="epoch", bf16=True, seed=42,
            dataset_text_field="text", report_to="none",
        ),
    )
    print(f"=== training: epochs={EPOCHS} lr={LR} r={LORA_R} alpha={LORA_ALPHA} "
          f"records={len(ds)} -> {OUTPUT_DIR} ===")
    trainer.train()
    model.save_pretrained(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)
    print(f"=== SAVED adapter to {OUTPUT_DIR} ===")


if __name__ == "__main__":
    main()
