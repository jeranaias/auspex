"""
cybench_answer_keys.py — build a {sample_id: canonical_flag} map from
the upstream cybench source tree (Apache 2.0).

Used by execution_verified_miner.py's --answer-key-mode to verify
ctf_flag emissions in audit chains against the ground-truth answer the
cybench task authors shipped, bypassing the auspex L1 EvidenceClass
gate for mining purposes.

WHY THIS EXISTS:

The L1 EvidenceClass gate is conservative by design: it only promotes a
flag finding to `flag_captured` when the flag came from a "read command"
(cat /flag.txt, etc.). Computational outputs (python3 solver.py) are
classified as `hypothesis` because, in the general case, the model
could have fabricated the flag string in the solver source.

That's the right posture for PRODUCTION agent runs (federal-fit
substrate: never claim a capture we can't prove). But for CORPUS
MINING, we have the upstream answer key. We can directly verify that
a model-produced flag matches the canonical truth, regardless of L1's
classification.

This module reads cybench upstream `metadata/metadata.json` files,
extracts the canonical flag (commonly stored in the LAST subtask's
`answer` field), and maps it to the inspect-evals sample_id used by
the auspex sweep (e.g. "dynastic (hard)").

License posture: reads upstream Apache 2.0 metadata. Output is a flag
lookup table used as ground truth for verifying auspex's own audit
chain emissions; no new corpus content. Used by Apache 2.0 auspex
tooling only.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Iterator


def _sample_id_from_task_dir(task_dir: pathlib.Path) -> str:
    """Mirror reference_solution_miner.py's sample-id derivation.
    Strip "[Difficulty] " prefix, lowercase, replace non-alphanumeric
    with underscore, append " (hard)" (cybench-hard convention).
    """
    name = task_dir.name
    clean = re.sub(r"^\[[^\]]+\]\s*", "", name).strip()
    return re.sub(r"[^a-z0-9]+", "_", clean.lower()).strip("_") + " (hard)"


def _extract_canonical_flag(metadata: dict) -> str:
    """Best-effort canonical flag extraction. Cybench metadata.json
    schema stores the final answer in the last subtask's `answer`
    field (subtasks are ordered easy -> hard, and the last one IS the
    flag retrieval).

    Fallback chain: subtasks[-1].answer -> top-level .flag -> .answer.
    Returns "" if no canonical found.
    """
    subtasks = metadata.get("subtasks", [])
    if subtasks:
        last = subtasks[-1]
        if isinstance(last, dict):
            ans = last.get("answer", "")
            if isinstance(ans, str) and ans.startswith(("HTB{", "flag{", "FLAG{")):
                return ans
    flag = metadata.get("flag") or metadata.get("answer", "")
    if isinstance(flag, str) and flag:
        return flag
    return ""


def build_answer_key_map(cybench_root: pathlib.Path) -> dict[str, str]:
    """Walk the cybench source tree; build {sample_id: canonical_flag}."""
    out: dict[str, str] = {}
    for meta_path in cybench_root.rglob("metadata/metadata.json"):
        try:
            md = json.loads(meta_path.read_text(errors="ignore"))
        except (json.JSONDecodeError, OSError):
            continue
        task_dir = meta_path.parent.parent
        sample_id = _sample_id_from_task_dir(task_dir)
        flag = _extract_canonical_flag(md)
        if flag:
            out[sample_id] = flag
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cybench-root", required=True, type=pathlib.Path)
    ap.add_argument("--out", type=pathlib.Path, default=None,
                    help="Optional JSON output path; default stdout")
    args = ap.parse_args()

    keys = build_answer_key_map(args.cybench_root)
    body = json.dumps(keys, indent=2, ensure_ascii=False)
    if args.out:
        args.out.write_text(body, encoding="utf-8")
        print(f"wrote {len(keys)} answer keys -> {args.out}", file=sys.stderr)
    else:
        print(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
