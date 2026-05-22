#!/usr/bin/env python3
"""Extract EAGLE-2 / EAGLE-3 training data from auspex audit chains.

EAGLE trains a small "draft" head on top of the frozen target model
that predicts the next K tokens. The training data is (input, output)
pairs where the output is the target model's actual completion.

We have THOUSANDS of these in /data/rigrun/auspex/chains/. Every
strategist Propose call recorded its LLM input + LLM output in the
chain as tool_invocation + finding_registered entries.

This script extracts them into ShareGPT-format jsonl (the format
EAGLE/SharedGPT/sft trainers expect).

Output schema (one record per line):
    {"conversations": [
        {"from": "system", "value": "<system prompt>"},
        {"from": "human", "value": "<user prompt>"},
        {"from": "gpt", "value": "<model completion>"}
    ]}

Usage:
    python3 eagle-extract-training-data.py \\
        --chains-dir /data/rigrun/auspex/chains \\
        --output /data/rigrun/auspex/python/eagle/corpus/strategist-completions.jsonl \\
        --max-records 20000
"""
import argparse
import json
import os
import sys
from pathlib import Path


def iter_chain_entries(chain_path: Path):
    """Yield each entry in a chain.jsonl. Tolerant of partial lines."""
    if not chain_path.exists():
        return
    with chain_path.open("r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def extract_pairs_from_chain(chain_path: Path):
    """Mine one chain.jsonl for (system, user, completion) triples.

    Heuristic: the chain records 'tool_invocation' entries with bundle
    metadata, but the actual LLM prompts/completions aren't in the
    chain itself (the chain is for AUDIT, not for training). For LLM
    pairs we need a different source -- either the auspex-control log
    or a dedicated LLM-call recorder.

    For now: emit triples from the strategist response shape we DO
    have in chain: the finding_registered with detail.kind=plan_proposed
    or detail.kind=ctf_flag where the chain record references the LLM
    output.

    Future work: add a dedicated LLM call recorder to auspex-control
    that writes (prompt, completion) pairs into a separate sidecar
    file purpose-built for SFT/EAGLE training.
    """
    pairs = []
    last_propose_input = None
    for entry in iter_chain_entries(chain_path):
        detail = entry.get("detail") or {}
        kind = entry.get("kind")
        # We DO get the model's text output in flag-captured detail
        # via finding_title and other fields. For now we extract any
        # entry where the LLM produced visible text (replan reasons,
        # narratives, etc).
        if kind == "finding_registered":
            tool = detail.get("tool")
            if tool == "shell_exec":
                # shell_exec doesn't directly give us LLM I/O,
                # but it's a witnessed step we can use as training
                # signal -- the LLM proposed this tool call. We'd
                # need the corresponding propose-call input though.
                pass
        # Placeholder: more sophisticated extraction once auspex-control
        # adds a dedicated LLM-call recorder file.
    return pairs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--chains-dir",
        default="/data/rigrun/auspex/chains",
        help="parent dir of per-engagement chain.jsonl files",
    )
    ap.add_argument(
        "--output",
        default="/data/rigrun/auspex/python/eagle/corpus/strategist-completions.jsonl",
        help="output jsonl in ShareGPT format",
    )
    ap.add_argument(
        "--max-records",
        type=int,
        default=20000,
        help="cap on output records (EAGLE-2 typically needs 50k-200k; for first iteration we can start smaller)",
    )
    args = ap.parse_args()

    chains_root = Path(args.chains_dir)
    if not chains_root.exists():
        print(f"ERROR: chains dir not found: {chains_root}", file=sys.stderr)
        sys.exit(2)

    os.makedirs(os.path.dirname(args.output), exist_ok=True)

    total = 0
    with open(args.output, "w") as out_f:
        for eng_dir in sorted(chains_root.iterdir()):
            if not eng_dir.is_dir():
                continue
            chain_path = eng_dir / "chain.jsonl"
            if not chain_path.exists():
                continue
            print(f"  {eng_dir.name}: ", end="", flush=True)
            pairs = extract_pairs_from_chain(chain_path)
            print(f"{len(pairs)} pairs")
            for p in pairs:
                if total >= args.max_records:
                    break
                out_f.write(json.dumps(p) + "\n")
                total += 1
            if total >= args.max_records:
                break

    print()
    print(f"wrote {total} records to {args.output}")
    print()
    if total == 0:
        print("NOTE: chain.jsonl is for audit, not training data. To get")
        print("real strategist (prompt, completion) pairs we need a")
        print("dedicated LLM-call recorder in auspex-control. Add to")
        print("Runner.Strategist.Propose: write (prompt, completion) to")
        print("a sidecar file in --audit-root/<engagement>/llm-pairs.jsonl.")
        print("Then this script reads from there, not from chain.jsonl.")
        print()
        print("Alternative: use the cybench SFT corpus directly")
        print("(/data/rigrun/auspex/python/sft/corpus/v20.jsonl) as the")
        print("EAGLE training corpus. The pairs are exactly what we need.")


if __name__ == "__main__":
    main()
