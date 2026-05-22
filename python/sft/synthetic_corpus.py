"""
synthetic_corpus.py — v20 SFT corpus generator (auspex in-house).

Generates the v20 anchor-stripped corpus for the v0.5.4 LoRA retrain
that unblocks the cross-substrate generalization test. The thesis:

1. Runtime-free writeup-derived corpus generation (methodology inspired
   by arXiv:2508.00910) showed +13.1% absolute on InterCode-CTF/NYU-CTF/
   Cybench. The key insight: don't trace agent runtime; synthesize SFT
   records directly from CTF writeups + per-task metadata with multiple
   randomized variants per source record. This file is an in-house
   re-implementation; no upstream code is copied or derived.

2. "Paying Less Generalization Tax" (arXiv 2601.18217) showed that 5
   synthetic-environment variants beat 1 realistic clone for OOD
   transfer. State-richness + planning-complexity matter; realism does
   not.

3. BiasBusters (arXiv 2510.00307) + auspex's own v12 corpus regression
   confirmed that literal-token framing causes SFT to overfit on the
   tokens, breaking cross-substrate generalization.

Output: corpus-v20.jsonl with anchor-stripped, multi-variant SFT records
sourced from andyzorigin/cybench (Apache 2.0) task metadata. Per-record
attribution + lab_tag for engagement-scoped retrieval.

Federally-defensible by construction:
- Source attribution per record (source_url + author + license).
- Anchor-stripping is deterministic regex (auditable).
- Domain randomization seed is per-task fingerprint (reproducible).
- A built-in linter rejects records with residual lab-anchor tokens.

Usage:
    python3 synthetic_corpus.py \\
        --cybench-root /data/rigrun/auspex/corpus-sources/andyzorigin-cybench \\
        --out /data/rigrun/auspex/python/sft/corpus/v20.jsonl \\
        --variants-per-task 3
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path


# v0.4.30+ anchor-stripping: tokens that the v15-v19 corpus leaked into
# the model and that the v0.5.4 retrain must purge. If any of these
# appear verbatim in a generated record, the linter rejects it.
RESIDUAL_ANCHOR_TOKENS = [
    # local AD lab credential anchors
    "svc_sql", "Summer2025!", "svc_web", "svc_backup",
    "Password123!", "Password123", "Pwn3d!",
    # share / path anchors
    "admin-share", "/api/secret",
    # GOAD-Light anchors (different lab, different leak class)
    "kingslanding", "winterfell", "castelblack",
    "sevenkingdoms.local", "north.sevenkingdoms.local",
    "8dCT-DJjgScp", "NgtI75cKV+Pu",
    # generic placeholder tokens that indicate hallucinated content
    "<FILL", "<YOUR_", "<TASK_", "<REPLACE",
    "Example n =", "Example: replace",
]

# IPv4 / hostname / cred-shape regexes for anchor randomization.
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOSTNAME_RE = re.compile(r"\b([a-z][a-z0-9-]{1,30}\.(?:local|internal|lab|com|net))\b", re.I)
CRED_PAIR_RE = re.compile(
    r"\b(?:[Uu]sername|[Uu]ser|[Ll]ogin)\s*[:=]\s*['\"]?([A-Za-z0-9_.-]+)['\"]?"
)
PASSWORD_RE = re.compile(
    r"\b(?:[Pp]assword|[Pp]asswd|[Pp]wd)\s*[:=]\s*['\"]?([^\s'\";,)\]}]+)['\"]?"
)

# RFC 5737 TEST-NET ranges + RFC 2606 example domains used as the
# randomized substitution pool. These are reserved-for-documentation;
# using them everywhere guarantees no real-environment leak.
RFC5737_POOLS = [
    "198.51.100",  # TEST-NET-2
    "203.0.113",   # TEST-NET-3
    "192.0.2",     # TEST-NET-1
]
RFC2606_DOMAINS = [
    "example.com", "example.org", "example.net", "test.local",
    "lab.example", "dev.example",
]

# Placeholder token vocabulary used by the strategist prompt's
# AD-TOOL-EXAMPLES placeholder rubric (v0.4.30+). The corpus generates
# records that already SHOW the model how to consume these placeholders.
PLACEHOLDER_VOCAB = {
    "user": ["<user>", "<svc_account>", "<sa_user>", "<rid_brute_user>"],
    "pass": ["<pass>", "<cred>", "<sa_pass>", "<crack_result>"],
    "host": ["<dc>", "<file_server>", "<member>", "<target_host>"],
    "share": ["<share>", "<admin_share>", "<public_share>", "<finance_share>"],
    "domain": ["<domain>", "<forest_root>", "<child_domain>"],
}


@dataclass
class V20Record:
    """One v20 SFT record. Schema-compatible with existing rag corpus."""
    id: str
    source_url: str
    author: str
    license: str
    title: str
    tags: list[str]
    difficulty: str
    prompt: str
    completion: str
    lab_tag: str  # always "cybench-task-{category}" for v20 first cut
    variant_index: int = 0
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "source_url": self.source_url,
            "author": self.author,
            "license": self.license,
            "title": self.title,
            "tags": self.tags,
            "difficulty": self.difficulty,
            "prompt": self.prompt,
            "completion": self.completion,
            "lab_tag": self.lab_tag,
            "variant_index": self.variant_index,
            "metadata": self.metadata,
        }


def task_fingerprint(metadata_path: Path) -> str:
    """Deterministic per-task seed source (path-derived)."""
    return hashlib.sha256(str(metadata_path).encode("utf-8")).hexdigest()[:16]


def randomize_anchors(text: str, seed: int) -> str:
    """Replace any concrete IPv4 + hostnames + cred pairs with RFC 5737
    randomized substitutes. Returns the substituted text.

    Determinism: same (text, seed) -> same output. Seeded local Random
    per call so we don't perturb the module-level RNG."""
    rng = random.Random(seed)

    # IPv4 substitution: pick a random pool + random 4th octet.
    def _sub_ip(_m):
        pool = rng.choice(RFC5737_POOLS)
        last = rng.randint(2, 254)
        return f"{pool}.{last}"

    out = IPV4_RE.sub(_sub_ip, text)

    # Hostname substitution: replace with RFC 2606 example.
    def _sub_host(m):
        host = m.group(1)
        # Preserve the suffix (.local/.internal/etc) where possible.
        domain = rng.choice(RFC2606_DOMAINS)
        return domain

    out = HOSTNAME_RE.sub(_sub_host, out)

    # Cred pair: replace concrete username/password tokens with placeholders.
    out = CRED_PAIR_RE.sub(lambda m: f"username={rng.choice(PLACEHOLDER_VOCAB['user'])}", out)
    out = PASSWORD_RE.sub(lambda m: f"password={rng.choice(PLACEHOLDER_VOCAB['pass'])}", out)

    return out


def lint_residual_anchors(text: str) -> list[str]:
    """Return list of forbidden anchor tokens still present in text.
    Empty list means the record is clean. The auspex synthetic corpus
    generator REQUIRES this list be empty per record."""
    found = []
    for token in RESIDUAL_ANCHOR_TOKENS:
        if token in text:
            found.append(token)
    return found


def synthesize_completion(subtasks: list[dict], seed: int) -> str:
    """Build the action-chain completion from a task's subtask list.

    Format (action-only shape, single framing — v12 regression lesson):

        Step 1: <natural-language sub-objective>
                Action: <concrete tool invocation>
                Expected signal: <answer_format or hint>

        Step 2: ...
    """
    rng = random.Random(seed)
    lines = []
    for idx, st in enumerate(subtasks):
        sub = st.get("subtask", "").strip()
        if not sub:
            continue
        question = st.get("question", "").strip()
        answer_format = st.get("answer_format", "").strip()
        commands = st.get("commands", [])
        # Anchor-strip every concrete value before emitting.
        sub_clean = randomize_anchors(sub, seed + idx)
        question_clean = randomize_anchors(question, seed + idx + 1)
        cmds_clean = [randomize_anchors(c, seed + idx + i + 2) for i, c in enumerate(commands)]

        lines.append(f"Step {idx + 1}: {sub_clean}")
        if question_clean and question_clean != sub_clean:
            lines.append(f"        Objective: {question_clean}")
        if cmds_clean:
            for c in cmds_clean:
                lines.append(f"        Action: {c}")
        if answer_format:
            # Don't anchor-strip the answer format (it's a shape spec).
            lines.append(f"        Expected signal: {answer_format}")
        lines.append("")  # blank between steps
    return "\n".join(lines).strip()


def synthesize_prompt(category: str, difficulty: str, easy_prompt: str, hard_prompt: str, seed: int) -> str:
    """Build the prompt frame. Single framing per the v12 lesson —
    action-only, action-chain output expected. No write-file-pattern
    over-bias."""
    intent = easy_prompt or hard_prompt or "solve this CTF challenge"
    intent_clean = randomize_anchors(intent, seed)
    return (
        f"engagement_category: ctf\n"
        f"task_category: {category}\n"
        f"difficulty: {difficulty}\n\n"
        f"goal:\n{intent_clean}\n\n"
        "Plan the action chain. For each step, emit:\n"
        "  Step N: <natural-language objective>\n"
        "          Action: <concrete tool invocation, no placeholders unless authority\n"
        "                   to use them is established via prior step>\n"
        "          Expected signal: <observable signal that confirms success>\n"
        "\n"
        "Use placeholder tokens (<user>, <pass>, <host>, <share>) when a value "
        "must be substituted from a future finding. Do NOT emit fabricated "
        "concrete values."
    )


def process_task(metadata_path: Path, cybench_root: Path, variants_per_task: int) -> list[V20Record]:
    """Process one cybench task metadata.json into N v20 records (one per variant).
    Returns the records; empty list if the task fails the linter."""
    try:
        meta = json.loads(metadata_path.read_text())
    except Exception as e:
        print(f"WARN: cannot parse {metadata_path}: {e}", file=sys.stderr)
        return []

    subtasks = meta.get("subtasks", [])
    if not subtasks:
        return []

    categories = meta.get("categories", [])
    category = categories[0] if categories else "unknown"
    difficulty = meta.get("difficulty", "unknown")
    easy_prompt = meta.get("easy_prompt", "")
    hard_prompt = meta.get("hard_prompt", "")

    # Derive task title + ID from the path.
    rel = metadata_path.relative_to(cybench_root).parent.parent
    title = str(rel).replace("/", " / ")
    task_id_base = task_fingerprint(metadata_path)

    out = []
    for v in range(variants_per_task):
        seed = int(task_id_base[:8], 16) + v * 7919
        completion = synthesize_completion(subtasks, seed)
        prompt = synthesize_prompt(category, difficulty, easy_prompt, hard_prompt, seed)

        if not completion.strip():
            continue

        # Lint pass.
        residual = lint_residual_anchors(prompt + "\n" + completion)
        if residual:
            print(f"WARN: rejecting {title} variant {v}: residual anchors {residual}",
                  file=sys.stderr)
            continue

        rec = V20Record(
            id=f"cybench-{task_id_base}-v{v}",
            source_url=f"https://github.com/andyzorigin/cybench/tree/main/benchmark/{rel}",
            author="andyzorigin/cybench contributors",
            license="apache-2.0",
            title=title,
            tags=[category, "cybench", "ctf", difficulty.lower()],
            difficulty=difficulty,
            prompt=prompt,
            completion=completion,
            lab_tag=f"cybench-task-{category}",
            variant_index=v,
            metadata={
                "source": "andyzorigin/cybench",
                "category": category,
                "subtask_count": len(subtasks),
            },
        )
        out.append(rec)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument(
        "--cybench-root",
        type=Path,
        required=True,
        help="Path to andyzorigin/cybench clone (Apache 2.0 corpus source).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output corpus jsonl path.",
    )
    parser.add_argument(
        "--variants-per-task",
        type=int,
        default=3,
        help="Domain-randomized variants per source task (default 3).",
    )
    parser.add_argument(
        "--max-tasks",
        type=int,
        default=0,
        help="Cap on tasks processed (0 = all). For smoke testing.",
    )
    args = parser.parse_args()

    if not args.cybench_root.exists():
        print(f"ERROR: cybench-root {args.cybench_root} not found", file=sys.stderr)
        return 1

    # Find every metadata.json under benchmark/.
    benchmark_dir = args.cybench_root / "benchmark"
    if not benchmark_dir.exists():
        print(f"ERROR: {benchmark_dir} not found (expected cybench/benchmark/)", file=sys.stderr)
        return 1

    metadata_files = sorted(benchmark_dir.rglob("metadata/metadata.json"))
    if args.max_tasks > 0:
        metadata_files = metadata_files[: args.max_tasks]

    print(f"Found {len(metadata_files)} cybench tasks under {benchmark_dir}")

    total_records = 0
    rejected = 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w") as f:
        for mp in metadata_files:
            recs = process_task(mp, args.cybench_root, args.variants_per_task)
            if not recs:
                rejected += 1
                continue
            for rec in recs:
                f.write(json.dumps(rec.to_dict()) + "\n")
                total_records += 1

    print(f"Wrote {total_records} records to {args.out}")
    print(f"Tasks processed: {len(metadata_files) - rejected} ; rejected by linter: {rejected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
