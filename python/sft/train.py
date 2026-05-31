#!/usr/bin/env python3
"""auspex-gemma-ctf SFT training -- PRODUCTION.

LoRA fine-tune of an abliterated Gemma base on the CTF write-ups
corpus produced by corpus-prep.py.

Hardware: GH200 480GB (preferred) or RigRun Elite RTX PRO 6000 96GB.

For 31B base: stop competing GPU users (e.g. vLLM) before launch.
For smoke-test runs use --base google/gemma-2-2b-it (fits in ~16GB)
to validate the pipeline end-to-end without disturbing vLLM.

Usage:
    # Smoke (small base, runs alongside vLLM):
    python train.py \\
        --base google/gemma-2-2b-it \\
        --dataset corpus/v1.jsonl \\
        --output checkpoints/smoke-2b \\
        --epochs 1 --max-samples 50

    # Production (31B base, requires free GPU):
    python train.py \\
        --base /data/rigrun/models/gemma-4-31b-it-abliterated \\
        --dataset corpus/v1.jsonl \\
        --output checkpoints/gemma-4-31b-ctf-v1 \\
        --epochs 3 --lora-rank 32
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import random
import sys
from pathlib import Path
from typing import Sequence

log = logging.getLogger("sft_train")


def main(argv: Sequence[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", required=True,
                   help="HF id or local path of base model")
    p.add_argument("--dataset", required=True, help="jsonl from corpus-prep.py")
    p.add_argument("--output", required=True, help="checkpoint output dir")
    p.add_argument("--epochs", type=int, default=3)
    p.add_argument("--lora-rank", type=int, default=32)
    p.add_argument("--lora-alpha", type=int, default=64)
    p.add_argument("--lora-dropout", type=float, default=0.05)
    p.add_argument("--target-modules", default="q_proj,k_proj,v_proj,o_proj",
                   help="comma-separated module names for LoRA")
    p.add_argument("--batch-size", type=int, default=2)
    p.add_argument("--grad-accum", type=int, default=8)
    p.add_argument("--lr", type=float, default=2e-4)
    p.add_argument("--max-seq-len", type=int, default=2048)
    p.add_argument("--max-samples", type=int, default=0,
                   help="if > 0, cap dataset size (smoke-test convenience)")
    p.add_argument("--warmup-steps", type=int, default=10)
    p.add_argument("--save-steps", type=int, default=500)
    p.add_argument("--log-steps", type=int, default=5)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--bf16", action="store_true", default=True)
    p.add_argument("--no-bf16", dest="bf16", action="store_false")
    p.add_argument("--load-in-4bit", action="store_true",
                   help="QLoRA: load base in 4-bit to fit larger models")
    args = p.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    random.seed(args.seed)

    log.info("auspex-gemma-ctf SFT")
    log.info("base: %s", args.base)
    log.info("dataset: %s", args.dataset)
    log.info("output: %s", args.output)
    log.info("epochs=%d lora_rank=%d lr=%g bf16=%s 4bit=%s",
             args.epochs, args.lora_rank, args.lr, args.bf16, args.load_in_4bit)

    # Imports kept lazy so --help works without the full ML stack.
    try:
        import torch
        from transformers import (
            AutoModelForCausalLM, AutoTokenizer, TrainingArguments,
        )
        from peft import LoraConfig, get_peft_model, TaskType, prepare_model_for_kbit_training
        from trl import SFTTrainer, SFTConfig
        from datasets import load_dataset
    except ImportError as ex:
        log.error("missing ML dependency: %s", ex)
        log.error("install: pip install torch transformers peft trl datasets accelerate bitsandbytes")
        return 4

    log.info("loading tokenizer...")
    tokenizer = AutoTokenizer.from_pretrained(args.base, trust_remote_code=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    log.info("loading base model...")
    model_kwargs = {
        "trust_remote_code": False,
        "torch_dtype": torch.bfloat16 if args.bf16 else torch.float16,
    }
    if args.load_in_4bit:
        from transformers import BitsAndBytesConfig
        model_kwargs["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_compute_dtype=torch.bfloat16 if args.bf16 else torch.float16,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
        )
    else:
        model_kwargs["device_map"] = "auto"

    model = AutoModelForCausalLM.from_pretrained(args.base, **model_kwargs)
    if args.load_in_4bit:
        model = prepare_model_for_kbit_training(model)

    log.info("attaching LoRA adapter...")
    requested_targets = [t.strip() for t in args.target_modules.split(",") if t.strip()]

    # Gemma 4 is MULTIMODAL: the model has both `vision_tower` (image
    # encoder) AND `language_model` (text). Each side has its own
    # {q,k,v,o}_proj. PEFT's endswith-matching would target BOTH if we
    # passed plain ["q_proj", ...] -- which means:
    #   1. the vision tower's projections (Gemma4ClippableLinear) trip
    #      PEFT's "module type not supported" error
    #   2. even if we sidestep that, vision-tower LoRA params never see
    #      text gradients, so grad_norm stays 0
    #
    # Fix: walk named_modules() once, collect FULL names of text-LM-only
    # projections (anything under language_model, not vision_tower).
    text_lm_targets: list[str] = []
    suffix_tuple = tuple(requested_targets)
    for name, mod in model.named_modules():
        if "vision_tower" in name:
            continue
        if isinstance(mod, torch.nn.Linear) and any(
            name.endswith("." + s) or name == s for s in suffix_tuple
        ):
            text_lm_targets.append(name)
    if text_lm_targets:
        effective_targets = text_lm_targets
        log.info("text-LM-only LoRA targets: %d modules, e.g. %s",
                 len(text_lm_targets), text_lm_targets[0])
    else:
        effective_targets = requested_targets
        log.info("no multimodal layout detected; using raw target_modules: %s",
                 ", ".join(effective_targets))

    peft_config = LoraConfig(
        r=args.lora_rank,
        lora_alpha=args.lora_alpha,
        lora_dropout=args.lora_dropout,
        bias="none",
        task_type=TaskType.CAUSAL_LM,
        target_modules=effective_targets,
    )
    model = get_peft_model(model, peft_config)
    model.print_trainable_parameters()

    # Crucial for gradient flow: make the input embeddings produce
    # outputs that require grad, so the back-prop chain from the
    # final cross-entropy loss reaches the LoRA params attached to
    # deep linear projections. Without this hook, grad_norm stays at
    # 0 on every step and the LoRA never trains (observed on Gemma 4
    # 31B abliterated with PEFT 0.19 + trl 1.4). This is the
    # equivalent of what prepare_model_for_kbit_training does for
    # quantized models -- we also call it here for bf16 because the
    # frozen-base + nested-module-LoRA case has the same symptom.
    if hasattr(model, "enable_input_require_grads"):
        model.enable_input_require_grads()
    elif hasattr(model, "base_model") and hasattr(model.base_model, "enable_input_require_grads"):
        model.base_model.enable_input_require_grads()
    # Gradient checkpointing without use_reentrant=False detaches the
    # embedding grad in PEFT 0.19 + transformers 5.x, producing
    # grad_norm = 0 throughout training. Pass the non-reentrant
    # variant explicitly.
    if hasattr(model, "gradient_checkpointing_enable"):
        try:
            model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
        except TypeError:
            model.gradient_checkpointing_enable()

    # transformers 5.x enforces `mm_token_type_ids` on the multimodal Gemma-4
    # forward during training (raises ValueError when self.training and it is
    # None). For text-only SFT every token is a text token, so inject an
    # all-zero mm_token_type_ids whenever the trainer omits it. Reassigning the
    # instance .forward intercepts the trainer's model(**inputs) call (nn.Module
    # __call__ resolves the instance attribute first). Without this, training on
    # gemma-4-31b-it-abliterated dies at step 0 under transformers >=5.5.
    _orig_forward = model.forward

    def _forward_with_mm(*fargs, **fkwargs):
        ids = fkwargs.get("input_ids")
        if ids is not None and fkwargs.get("mm_token_type_ids") is None:
            fkwargs["mm_token_type_ids"] = torch.zeros_like(ids)
        return _orig_forward(*fargs, **fkwargs)

    model.forward = _forward_with_mm

    # Diagnostic: sample the first 4 LoRA param names + their requires_grad
    # to verify they actually train. If any show False here, PEFT wrapping
    # didn't take effect against the Gemma4ClippableLinear wrapper.
    trainable_named = [
        (n, p.requires_grad) for n, p in model.named_parameters() if p.requires_grad
    ]
    log.info("trainable param sample: %s",
             ", ".join(f"{n}={rg}" for n, rg in trainable_named[:4]))
    log.info("total trainable param names: %d", len(trainable_named))

    log.info("loading dataset from %s...", args.dataset)
    dataset = load_dataset("json", data_files=args.dataset, split="train")
    if args.max_samples and len(dataset) > args.max_samples:
        dataset = dataset.shuffle(seed=args.seed).select(range(args.max_samples))
    log.info("dataset size: %d", len(dataset))

    def fmt(ex):
        return {"text": ex["prompt"] + "\n\n### Solution:\n" + ex["completion"] + tokenizer.eos_token}
    dataset = dataset.map(fmt, remove_columns=[c for c in dataset.column_names if c != "text"])

    out_path = Path(args.output)
    out_path.mkdir(parents=True, exist_ok=True)

    # trl 1.x API: SFTConfig wraps text-field + max-length; SFTTrainer
    # receives (model, args, train_dataset, processing_class=tokenizer).
    # The dataset must already have a "text" column (we mapped it above).
    cfg_kwargs = dict(
        output_dir=str(out_path),
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        gradient_accumulation_steps=args.grad_accum,
        learning_rate=args.lr,
        warmup_steps=args.warmup_steps,
        logging_steps=args.log_steps,
        save_steps=args.save_steps,
        bf16=args.bf16,
        seed=args.seed,
        report_to="none",
        save_total_limit=2,
    )
    # Add max-length parameter under whichever name this trl version uses.
    import inspect as _inspect
    sft_cfg_params = set(_inspect.signature(SFTConfig.__init__).parameters)
    if "max_length" in sft_cfg_params:
        cfg_kwargs["max_length"] = args.max_seq_len
    elif "max_seq_length" in sft_cfg_params:
        cfg_kwargs["max_seq_length"] = args.max_seq_len
    if "dataset_text_field" in sft_cfg_params:
        cfg_kwargs["dataset_text_field"] = "text"
    cfg = SFTConfig(**cfg_kwargs)

    sft_trainer_params = set(_inspect.signature(SFTTrainer.__init__).parameters)
    trainer_kwargs = dict(model=model, args=cfg, train_dataset=dataset)
    if "processing_class" in sft_trainer_params:
        trainer_kwargs["processing_class"] = tokenizer
    elif "tokenizer" in sft_trainer_params:
        trainer_kwargs["tokenizer"] = tokenizer
    trainer = SFTTrainer(**trainer_kwargs)

    log.info("starting training...")
    trainer.train()
    log.info("training complete; saving adapter to %s", out_path)
    trainer.save_model(str(out_path))
    tokenizer.save_pretrained(str(out_path))

    # Emit a model card-style provenance record alongside the adapter.
    provenance = {
        "base": args.base,
        "dataset": args.dataset,
        "n_examples": len(dataset),
        "epochs": args.epochs,
        "lora_rank": args.lora_rank,
        "lora_alpha": args.lora_alpha,
        "lr": args.lr,
        "seed": args.seed,
    }
    (out_path / "auspex-provenance.json").write_text(json.dumps(provenance, indent=2))
    log.info("done.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
