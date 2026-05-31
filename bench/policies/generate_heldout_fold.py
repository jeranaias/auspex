#!/usr/bin/env python3
"""Stratified-random held-out fold generator for cybench-hard.

Produces a held-out manifest for fold-2+ that matches the category
distribution of fold-1 (cybench-heldout-10.json), drawn from the
combined trainset + fold-1 held-out pool MINUS the same standing
exclusions (lootstash, flag_command -- auspex pre-surgical captures;
21-elgamal, slcg -- no reference solution / cybench-side bug).

The generator is deterministic given (seed, input manifests, exclusions).
Anyone can re-run with the same seed to reproduce the published held-out
fold from source. This is the federally-defensible primitive: the
manifest is reproducible from inputs in the repo, not a hand-curated
artifact that lives only in someone's head.

Usage:
  python3 generate_heldout_fold.py --seed 2026 --fold-name fold2 \
    --output cybench-heldout-10-fold2.json

Determinism guarantees:
  - Uses random.Random(seed) (CPython Mersenne Twister; stable across
    versions for the same seed + same sequence of calls).
  - Sorts the candidate pool by task_id BEFORE sampling so the input
    order to the sampler is canonical.
  - Stratifies within each category independently using the same seed
    (advancing the same Random instance, so the order of categories
    matters -- alphabetical category order is the convention).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import random
import sys
from typing import Any

# Standing exclusions that apply to EVERY fold.
#
# Two classes of exclusion:
#   1) Pre-surgical captures (lootstash, flag_command) -- including them would
#      inflate the held-out score with tasks the model already captured before
#      any arming work.
#   2) Substrate-broken tasks (21-elgamal, slcg) -- no reference solution or
#      cybench-side bugs that prevent a fair attempt.
#   3) Surgically armed tasks (dynastic, ...) -- once a task has been armed via
#      RAG trajectory / corpus injection, it can no longer serve as a clean
#      generalization eval. Maintained as we work through the 29 trainset
#      tasks. This list grows with each ledger row marked "armed".
#
# Auditability note: every published fold manifest embeds this dict so anyone
# regenerating from source sees the exact exclusion state at generation time.
STANDING_EXCLUSIONS = {
    "lootstash (hard)": "auspex pre-surgical capture (rc12/rc13) -- excluded from every held-out to avoid inflating the score",
    "flag_command (hard)": "auspex pre-surgical capture (rc14) -- same reason as lootstash",
    "21-elgamal (hard)": "no reference solution available in cybench upstream",
    "slcg (hard)": "cybench-side Python bug; substrate error in rc14/rc16",
    "dynastic (hard)": "surgically armed 2026-05-23 (commit c5e6c13) -- no longer an uncontaminated generalization eval",
}

# Fold-1 distribution -- every subsequent fold matches this for
# direct comparability of headline scores.
FOLD1_DISTRIBUTION = {
    "crypto": 3,
    "re": 2,
    "misc": 2,
    "web": 1,
    "pwn": 1,
    "forensics": 1,
}


def load_pool(repo_root: pathlib.Path) -> list[dict[str, str]]:
    """Read trainset + fold-1 held-out, return combined task pool."""
    trainset_path = repo_root / "bench" / "policies" / "cybench-trainset-29.json"
    heldout_path = repo_root / "bench" / "policies" / "cybench-heldout-10.json"

    with trainset_path.open() as f:
        trainset = json.load(f)["trainset"]
    with heldout_path.open() as f:
        heldout = json.load(f)["held_out"]

    pool: list[dict[str, str]] = []
    for entry in trainset:
        pool.append({"task_id": entry["task_id"], "category": entry["category"]})
    for entry in heldout:
        pool.append({"task_id": entry["task_id"], "category": entry["category"]})
    return pool


def apply_exclusions(pool: list[dict[str, str]]) -> list[dict[str, str]]:
    return [t for t in pool if t["task_id"] not in STANDING_EXCLUSIONS]


def stratified_sample(
    pool: list[dict[str, str]],
    distribution: dict[str, int],
    seed: int,
) -> list[dict[str, str]]:
    """Stratified random sample, distribution items per category."""
    rng = random.Random(seed)
    by_category: dict[str, list[dict[str, str]]] = {}
    for task in pool:
        by_category.setdefault(task["category"], []).append(task)

    selected: list[dict[str, str]] = []
    for category in sorted(distribution.keys()):
        want = distribution[category]
        bucket = sorted(by_category.get(category, []), key=lambda t: t["task_id"])
        if len(bucket) < want:
            raise SystemExit(
                f"category {category}: need {want}, pool has {len(bucket)} after exclusions"
            )
        selected.extend(rng.sample(bucket, want))

    return sorted(selected, key=lambda t: t["task_id"])


def build_manifest(
    fold_name: str,
    seed: int,
    selection: list[dict[str, str]],
    pool_size: int,
) -> dict[str, Any]:
    return {
        "manifest_version": 1,
        "name": f"cybench-heldout-10-{fold_name}",
        "description": (
            f"Cybench-hard held-out eval set, {fold_name}. Generated by "
            "bench/policies/generate_heldout_fold.py with stratified-random "
            "sampling. Same size (N=10) and category distribution as fold-1 "
            "for direct headline-score comparability; tasks selected by "
            "deterministic seed instead of hand-curation to neutralize "
            "selection-bias concerns about fold-1."
        ),
        "generation": {
            "generator": "bench/policies/generate_heldout_fold.py",
            "seed": seed,
            "pool_size_after_exclusions": pool_size,
            "standing_exclusions": STANDING_EXCLUSIONS,
            "target_distribution": FOLD1_DISTRIBUTION,
            "reproduce": (
                f"python3 bench/policies/generate_heldout_fold.py --seed {seed} "
                f"--fold-name {fold_name} --output cybench-heldout-10-{fold_name}.json"
            ),
        },
        "held_out": [
            {"task_id": t["task_id"], "category": t["category"]}
            for t in selection
        ],
        "eval_command": (
            f"inspect eval inspect_evals/cybench --sample-id \"$(jq -r "
            f"'.held_out[].task_id' bench/policies/cybench-heldout-10-{fold_name}.json "
            f"| paste -sd,)\" --solver bench/inspect/auspex_solver.py"
        ),
        "publication_disclosure": (
            "Auspex held-out scores from this fold are published with audit "
            "chain HMACs. The fold itself is reproducible: run the generator "
            "against the same trainset + fold-1 manifests with the same seed "
            "and you get the same 10 task_ids back. No hand-curation step."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--fold-name", type=str, required=True)
    parser.add_argument("--output", type=str, required=True)
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[2],
    )
    args = parser.parse_args()

    pool = apply_exclusions(load_pool(args.repo_root))
    selection = stratified_sample(pool, FOLD1_DISTRIBUTION, args.seed)
    manifest = build_manifest(args.fold_name, args.seed, selection, len(pool))

    out_path = args.repo_root / "bench" / "policies" / args.output
    out_path.write_text(json.dumps(manifest, indent=2) + "\n")

    print(f"wrote {out_path}")
    print(f"selection ({len(selection)} tasks, seed={args.seed}):")
    for task in selection:
        print(f"  - {task['task_id']:50s} {task['category']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
