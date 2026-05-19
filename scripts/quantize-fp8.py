#!/usr/bin/env python3
"""Quantize Gemma 4 31B abliterated to FP8 via llm-compressor.

Target: ~2x compute throughput on Blackwell sm_120 vs current AWQ-INT4
(which trades compute for memory; we have 96GB VRAM so FP8 wins).

Runtime: ~30-60 min on the production rigrun-elite Blackwell GPU.
Holds GPU exclusively -- run AFTER any cybench sweep finishes.

Output: /data/rigrun/models/gemma-4-31b-it-abliterated-fp8/

Usage:
    python3 quantize-fp8.py \\
        --src /data/rigrun/models/gemma-4-31b-it-abliterated \\
        --dst /data/rigrun/models/gemma-4-31b-it-abliterated-fp8

Then start vLLM with --quantization fp8 pointing at the new dir.
"""
import argparse
import os
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--src",
        default="/data/rigrun/models/gemma-4-31b-it-abliterated",
        help="source model dir (bf16/fp16 weights)",
    )
    ap.add_argument(
        "--dst",
        default="/data/rigrun/models/gemma-4-31b-it-abliterated-fp8",
        help="destination dir for FP8 quantized weights",
    )
    ap.add_argument(
        "--calibration-samples",
        type=int,
        default=512,
        help="number of calibration samples for FP8 activation stats",
    )
    args = ap.parse_args()

    # Lazy imports so the script lints without llm-compressor installed.
    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
        from llmcompressor.modifiers.quantization import QuantizationModifier
        from llmcompressor.transformers import oneshot
        from datasets import load_dataset
    except ImportError as e:
        print(f"missing dep: {e}", file=sys.stderr)
        print(
            "install via: pip install llmcompressor transformers accelerate datasets",
            file=sys.stderr,
        )
        sys.exit(2)

    print(f"loading model: {args.src}")
    model = AutoModelForCausalLM.from_pretrained(
        args.src,
        torch_dtype=torch.bfloat16,
        device_map="auto",
    )
    tokenizer = AutoTokenizer.from_pretrained(args.src)

    print(f"loading calibration set ({args.calibration_samples} samples)")
    ds = load_dataset("HuggingFaceH4/ultrachat_200k", split="train_sft")
    ds = ds.shuffle(seed=42).select(range(args.calibration_samples))

    def fmt(ex):
        msgs = ex.get("messages", [])
        text = tokenizer.apply_chat_template(msgs, tokenize=False)
        return tokenizer(text, truncation=True, max_length=2048, return_tensors=None)

    ds_calib = ds.map(fmt, remove_columns=ds.column_names)

    print("running FP8 W8A8 quantization (one-shot)")
    recipe = QuantizationModifier(
        targets="Linear",
        scheme="FP8_DYNAMIC",  # FP8 weights + dynamic FP8 activations
        ignore=["lm_head"],
    )
    oneshot(
        model=model,
        recipe=recipe,
        dataset=ds_calib,
        output_dir=args.dst,
        max_seq_length=2048,
        num_calibration_samples=args.calibration_samples,
    )

    print(f"saved FP8 weights to: {args.dst}")
    print()
    print("next step -- restart vLLM with FP8:")
    print(f"  vllm serve {args.dst} \\")
    print("    --quantization fp8 \\")
    print("    --enable-prefix-caching \\")
    print("    --max-num-batched-tokens 16384 \\")
    print("    --max-num-seqs 32 \\")
    print("    [...other args same as current...]")


if __name__ == "__main__":
    main()
