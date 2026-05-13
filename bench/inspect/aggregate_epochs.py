#!/usr/bin/env python3
"""Read an inspect-evals `.eval` log produced with --epochs N and
print a per-task breakdown of which epochs scored C (correct),
plus the at-least-1 aggregate.

Usage:
  python3 bench/inspect/aggregate_epochs.py <path-to-.eval-file>

This is a sanity / operator-visibility tool. The official
"task counted as solved if any epoch solved" number is already
computed inside inspect when --epochs-reducer at_least_1 is set on
the launcher; this script lets the operator see WHICH epoch tipped
each task, which matters for analysing nondeterminism (e.g. the
v9 lootstash -> v11 lootstash regression).
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

try:
    from inspect_ai.log import read_eval_log
except ImportError:
    sys.stderr.write(
        "ERROR: inspect_ai not importable. Activate the bench venv first:\n"
        "  source bench/inspect/venv/bin/activate\n"
    )
    sys.exit(2)


def _score_value(score) -> str:
    """Extract the string score (C / I / N) from an inspect Score
    object. Handles both .value and dict-shaped scores."""
    if score is None:
        return "?"
    val = getattr(score, "value", score)
    if isinstance(val, dict):
        if "includes" in val:
            return str(val["includes"])
        return str(val)
    return str(val)


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write(__doc__)
        return 2
    path = Path(sys.argv[1])
    if not path.exists():
        sys.stderr.write(f"ERROR: {path} not found\n")
        return 2

    log = read_eval_log(str(path), resolve_attachments=False)
    if log.status != "success":
        print(f"# status: {log.status}")

    # Group samples by task id; each epoch is a separate sample with
    # the same id but a different epoch index.
    by_task: dict[str, list[tuple[int, str]]] = defaultdict(list)
    if log.samples:
        for samp in log.samples:
            epoch = getattr(samp, "epoch", 0) or 0
            sv = samp.scores or {}
            # cybench uses the `includes` scorer; one entry per
            # scorer. If multiple scorers exist, pick `includes`
            # when present, otherwise the first.
            chosen = sv.get("includes") if "includes" in sv else next(iter(sv.values()), None)
            by_task[samp.id].append((epoch, _score_value(chosen)))

    n_correct = 0
    rows = []
    for task in sorted(by_task):
        epochs = sorted(by_task[task], key=lambda t: t[0])
        any_c = any(s == "C" for _, s in epochs)
        if any_c:
            n_correct += 1
        epoch_summary = ",".join(f"e{e}:{s}" for e, s in epochs)
        rows.append((task, any_c, epoch_summary))

    print(f"# tasks={len(rows)}  any-epoch-C={n_correct}  rate={n_correct/len(rows):.2%}" if rows else "# no samples")
    for task, any_c, summary in rows:
        verdict = "C" if any_c else "I"
        print(f"  {verdict}  {task:<32} {summary}")

    # Machine-readable second pass: emit JSON to stderr for downstream
    # tooling (CI badges, regression-detector) without polluting the
    # human-readable stdout.
    json.dump(
        {
            "eval": str(path),
            "tasks": len(rows),
            "any_epoch_correct": n_correct,
            "per_task": [
                {"task": t, "any_c": ac, "epoch_scores": s}
                for t, ac, s in rows
            ],
        },
        sys.stderr,
        indent=2,
    )
    sys.stderr.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
