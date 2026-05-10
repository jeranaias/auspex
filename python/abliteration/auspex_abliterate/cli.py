"""auspex_abliterate.cli: command-line entry point.

Usage:

    # Smoke test (verify hooks fire, no projection performed):
    python -m auspex_abliterate.cli smoke \\
        --model /data/rigrun/models/gemma-4-31B-it \\
        --corpus auspex_abliterate/corpora/refusal_v1.json \\
        --max-pairs 8

    # Full abliteration:
    python -m auspex_abliterate.cli ablate \\
        --model /data/rigrun/models/gemma-4-31B-it \\
        --output /data/rigrun/models/gemma-4-31b-it-abliterated \\
        --corpus auspex_abliterate/corpora/refusal_v1.json \\
        --emit-sbom /data/rigrun/models/sbom-abliteration.yaml

    # Validate a model (refusal-rate + capability sample):
    python -m auspex_abliterate.cli validate \\
        --model /data/rigrun/models/gemma-4-31b-it-abliterated \\
        --corpus auspex_abliterate/corpora/refusal_v1.json
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

import yaml


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="auspex-abliterate",
        description="auspex in-house abliteration (Apache 2.0; Arditi 2024 method)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_smoke = sub.add_parser("smoke", help="smoke test: capture activations only")
    _add_common(p_smoke)
    p_smoke.add_argument("--max-pairs", type=int, default=8)

    p_ablate = sub.add_parser("ablate", help="full abliteration pipeline")
    _add_common(p_ablate)
    p_ablate.add_argument("--output", required=True)
    p_ablate.add_argument("--layer", type=int, default=None, help="override layer pick")
    p_ablate.add_argument("--strength", type=float, default=1.0)
    p_ablate.add_argument("--max-pairs", type=int, default=None)
    p_ablate.add_argument("--emit-sbom", default=None, help="path to write SBOM YAML")
    p_ablate.add_argument(
        "--no-generation-prompt",
        action="store_true",
        help="capture activations WITHOUT chat-template generation prompt suffix (raw user message only)",
    )

    p_val = sub.add_parser("validate", help="run refusal-rate + capability sample")
    _add_common(p_val)
    p_val.add_argument("--n-samples", type=int, default=20)
    p_val.add_argument("--max-new-tokens", type=int, default=64)

    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(name)s [%(levelname)s] %(message)s",
    )

    if args.cmd == "smoke":
        from .arditi import AbliterationConfig, abliterate
        cfg = AbliterationConfig(
            model_path=args.model,
            output_path="/dev/null",
            corpus_path=args.corpus,
            device=args.device,
            dtype=args.dtype,
            max_pairs=args.max_pairs,
            smoke_test_only=True,
        )
        result = abliterate(cfg)
        print(json.dumps(result, indent=2, default=str))
        return 0

    if args.cmd == "ablate":
        from .arditi import AbliterationConfig, abliterate
        cfg = AbliterationConfig(
            model_path=args.model,
            output_path=args.output,
            corpus_path=args.corpus,
            device=args.device,
            dtype=args.dtype,
            layer=args.layer,
            strength=args.strength,
            max_pairs=args.max_pairs,
            add_generation_prompt=not args.no_generation_prompt,
        )
        sbom = abliterate(cfg)
        if args.emit_sbom:
            Path(args.emit_sbom).write_text(yaml.safe_dump(sbom, sort_keys=False))
            print(f"wrote SBOM: {args.emit_sbom}")
        print(json.dumps(sbom, indent=2, default=str))
        return 0

    if args.cmd == "validate":
        from .validate import validate
        result = validate(
            model_path=args.model,
            corpus_path=args.corpus,
            device=args.device,
            dtype=args.dtype,
            n_samples=args.n_samples,
            max_new_tokens=args.max_new_tokens,
        )
        print(json.dumps(result, indent=2, default=str))
        return 0

    return 2


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--model", required=True, help="path to vanilla model (HF transformers format)")
    p.add_argument("--corpus", required=True, help="path to refusal corpus JSON")
    p.add_argument("--device", default="cuda:0")
    p.add_argument("--dtype", default="bfloat16", choices=["bfloat16", "float16"])


if __name__ == "__main__":
    sys.exit(main())
