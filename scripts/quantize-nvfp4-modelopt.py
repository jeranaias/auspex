#!/usr/bin/env python3
"""Quantize Gemma 4 31B abliterated to NVFP4 via NVIDIA Model Optimizer.

NVFP4 (NVIDIA's 4-bit floating point, Blackwell-native via sm_120
FP4 tensor cores) targets ~1.5-2x throughput over FP8 with minimal
quality degradation per NVIDIA-published benchmarks.

Runtime: 30-60 min on Blackwell. GPU-exclusive (kill vLLM first).
Output dir: ~15 GB (vs 60 GB bf16 source, ~30 GB FP8).

After quantization, restart vLLM:
    vllm serve <output-dir> --quantization modelopt_fp4 ...
"""
import argparse
import os
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--src",
        default="/data/rigrun/models/gemma-4-31b-it-abliterated",
        help="source bf16/fp16 weights",
    )
    ap.add_argument(
        "--dst",
        default="/data/rigrun/models/gemma-4-31b-it-abliterated-nvfp4",
        help="destination dir for NVFP4 weights",
    )
    ap.add_argument(
        "--calibration-samples",
        type=int,
        default=256,
        help="calibration set size (256 is plenty for NVFP4)",
    )
    args = ap.parse_args()

    try:
        import torch
        import modelopt.torch.quantization as mtq
        from modelopt.torch.export import export_hf_checkpoint
        from transformers import AutoModelForCausalLM, AutoTokenizer
        from datasets import load_dataset
    except ImportError as e:
        print(f"missing dep: {e}", file=sys.stderr)
        print(
            "install via: pip install 'nvidia-modelopt[hf]'",
            file=sys.stderr,
        )
        sys.exit(2)

    print(f"loading model: {args.src}")
    model = AutoModelForCausalLM.from_pretrained(
        args.src,
        torch_dtype=torch.bfloat16,
        device_map="auto",
        trust_remote_code=True,
    )
    tokenizer = AutoTokenizer.from_pretrained(args.src)

    print(f"loading calibration dataset ({args.calibration_samples} samples)")
    ds = load_dataset(
        "HuggingFaceH4/ultrachat_200k",
        split="train_sft",
    )
    ds = ds.shuffle(seed=42).select(range(args.calibration_samples))

    def calibrate_loop():
        """Generator yielding calibration input_ids tensors."""
        for ex in ds:
            msgs = ex.get("messages", [])
            text = tokenizer.apply_chat_template(msgs, tokenize=False)
            enc = tokenizer(
                text,
                truncation=True,
                max_length=2048,
                return_tensors="pt",
            )
            yield enc.input_ids.to(model.device)

    def forward_loop(m):
        with torch.no_grad():
            for input_ids in calibrate_loop():
                m(input_ids)

    print("=" * 60)
    print("NVFP4 QUANTIZATION")
    print("=" * 60)
    # NVFP4 recipe -- weights and activations in FP4, with FP8 scaling.
    # ModelOpt's standard NVFP4 config; suitable for Blackwell.
    #
    # IMPORTANT: skip multimodal pipeline (vision_tower, embed_vision,
    # embed_audio). vLLM's Gemma 4 loads vision_tower via HF AutoModel
    # which uses plain nn.Linear (no quant_method), so quantizing those
    # layers produces a checkpoint vLLM cannot load. Auspex is text-only
    # in any case -- multimodal layers add zero runtime value.
    config = mtq.NVFP4_DEFAULT_CFG
    # quant_cfg is a LIST of pattern-rule dicts; append skip entries.
    # Each entry has shape {"quantizer_name": "*pattern*", "enable": False}.
    skip_patterns = [
        "*vision_tower*",
        "*embed_vision*",
        "*embed_audio*",
        "*audio_tower*",
    ]
    for pat in skip_patterns:
        config["quant_cfg"].append({"quantizer_name": pat, "enable": False})
    print(f"appended skip patterns: {skip_patterns}")

    print("running quantization (ModelOpt one-shot)")
    mtq.quantize(model, config, forward_loop=forward_loop)

    print(f"\nexporting quantized checkpoint to: {args.dst}")
    os.makedirs(args.dst, exist_ok=True)
    export_hf_checkpoint(
        model,
        export_dir=args.dst,
    )
    tokenizer.save_pretrained(args.dst)

    print(f"\nDONE. NVFP4 quantized model saved to: {args.dst}")
    print("\nrestart vLLM with:")
    print(f"  vllm serve {args.dst} \\")
    print("    --quantization modelopt_fp4 \\")
    print("    --enable-prefix-caching \\")
    print("    [...other args same as FP8 baseline...]")


if __name__ == "__main__":
    main()
