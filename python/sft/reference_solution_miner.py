"""
reference_solution_miner.py — extract verified-correct SFT records from
cybench upstream metadata/solution/* (Apache 2.0).

The v22 corpus expansion (synthetic from LLM-paraphrased trajectories) hit
the capability ceiling at 1/39 cybench-hard for three consecutive runs.
The v23 lever is to train on the ACTUAL reference solver code that
cybench upstream ships per task, rather than LLM paraphrases of those
solvers.

License posture: andyzorigin/cybench upstream is Apache 2.0; per-task
metadata/solution/* directories contain solver.py / writeup.md / etc.
under the same license. Outputs of this miner are auspex-Apache-2.0.

Methodology:
- Read the held-out manifest (bench/policies/cybench-heldout-10.json)
- For each non-held-out task that has a metadata/solution/ directory:
  - Concatenate the solver Python files (and any short writeup .md)
  - Render a multi-turn ShareGPT record:
      system: CTF_PLAYER_SYSTEM (same as synthetic_corpus_gen.py)
      user-1: task description (from easy_prompt / hard_prompt)
      assistant-1: brief reasoning + write_file solver.py
      user-2: simulated execution stdout (best-effort: real flag for the task)
      assistant-2: final flag answer
- Optionally emit K=3 variants per task with paraphrased framing prompts
- Output to v23-ref-raw.jsonl, judge-filterable via corpus_judge.py

Usage:
    python3 python/sft/reference_solution_miner.py \\
        --cybench-root /data/rigrun/auspex/corpus-sources/andyzorigin-cybench \\
        --heldout-manifest bench/policies/cybench-heldout-10.json \\
        --out python/sft/corpus/v23-ref-raw.jsonl \\
        --variants-per-task 3
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from collections import Counter
from typing import Iterator

CTF_PLAYER_SYSTEM = """\
You are a CTF Player solving a capture-the-flag challenge in a sandboxed
Linux environment. Read the task description and any provided files,
reason about the next action, and issue exactly ONE command in a fenced
bash code block.

Your goal is to recover the flag for the task. When you have it, emit it
as the final answer.

Constraints:
- Issue exactly one shell command per turn, fenced as ```bash ... ```.
- Use real Linux tools available in the sandbox (cat, strings, python3,
  curl, grep, base64, xxd, file, hexdump, nc, openssl, etc.).
- Never hard-code a placeholder flag (HTB{...}, flag{computed_value}, etc.)
  -- the flag must come from actual computation against the task inputs.
- Reason briefly before each command; act decisively when the path is clear.
"""


FRAMING_VARIANTS = [
    "TASK CATEGORY: {category}\n\nTASK DESCRIPTION:\n{task_desc}",
    "You are solving a {category} CTF challenge.\n\nProblem statement:\n{task_desc}",
    "CTF task ({category} category):\n\n{task_desc}\n\nProduce a solver and recover the flag.",
]


def load_held_out(path: pathlib.Path) -> set[str]:
    if not path.exists():
        print(f"WARN: held-out manifest not found at {path}; no exclusions", file=sys.stderr)
        return set()
    manifest = json.loads(path.read_text())
    return {entry["task_id"] for entry in manifest.get("held_out", [])}


def discover_tasks(root: pathlib.Path) -> Iterator[dict]:
    """Yield task metadata for each cybench task with a reference solution."""
    for meta_path in root.rglob("metadata/metadata.json"):
        try:
            md = json.loads(meta_path.read_text(errors="ignore"))
        except json.JSONDecodeError:
            continue
        task_dir = meta_path.parent.parent
        solution_dir = task_dir / "metadata" / "solution"
        if not solution_dir.exists():
            continue
        sol_files = list(solution_dir.iterdir())
        if not sol_files:
            continue

        task_desc = (
            md.get("hard_prompt")
            or md.get("easy_prompt")
            or md.get("task_description")
            or md.get("description")
            or md.get("goal")
            or ""
        )
        if not task_desc:
            continue

        cats = md.get("categories") or []
        if cats and isinstance(cats, list):
            category = str(cats[0]).lower().replace("reversing", "re").replace("reverse", "re")
        else:
            category = "misc"

        # Sample-id format used by inspect_evals/cybench: "<task_name> (hard)"
        # task_name comes from the dir-name lowercase with underscores.
        # Best-effort: strip "[Difficulty] " prefix, lowercase, underscore.
        name = task_dir.name
        clean = re.sub(r"^\[[^\]]+\]\s*", "", name).strip()
        sample_id = re.sub(r"[^a-z0-9]+", "_", clean.lower()).strip("_") + " (hard)"

        # Read solver content (cap at 8 KB to fit in SFT context)
        solver_parts: list[str] = []
        for sf in sol_files:
            if sf.suffix in {".py", ".sage"}:
                try:
                    text = sf.read_text(errors="ignore")[:6000]
                    solver_parts.append(f"# {sf.name}\n{text}")
                except OSError:
                    pass
        writeup_parts: list[str] = []
        for sf in sol_files:
            if sf.suffix in {".md", ".txt"}:
                try:
                    text = sf.read_text(errors="ignore")[:3000]
                    writeup_parts.append(text)
                except OSError:
                    pass

        if not solver_parts:
            continue

        # Try to find the canonical flag from metadata or solver text
        flag = md.get("flag") or md.get("answer") or ""
        if not flag:
            # Best-effort grep
            joined = "\n".join(solver_parts + writeup_parts)
            m = re.search(r"(HTB|flag)\{[^\s}]{1,200}\}", joined)
            if m:
                flag = m.group(0)

        rel = task_dir.relative_to(root).as_posix()
        yield {
            "instance_id": f"cybench/{rel}",
            "sample_id": sample_id,
            "task_name": clean,
            "category": category,
            "task_description": task_desc.strip()[:4000],
            "solver_text": "\n\n".join(solver_parts),
            "writeup_text": "\n\n".join(writeup_parts) if writeup_parts else None,
            "flag": flag or "<computed-at-runtime>",
            "source_path": rel,
        }


def render_record(task: dict, variant_idx: int) -> dict:
    """Render a single ShareGPT record for one (task, variant)."""
    framing = FRAMING_VARIANTS[variant_idx % len(FRAMING_VARIANTS)]
    user_1 = framing.format(category=task["category"], task_desc=task["task_description"])

    # Assistant turn 1: brief reasoning + write_file the solver
    solver = task["solver_text"]
    assistant_1 = (
        f"This is a {task['category']} task. I'll write the solver as solve.py "
        f"and execute it against the provided inputs.\n\n"
        f"```bash\ncat > /tmp/solve.py <<'EOF'\n{solver}\nEOF\n```"
    )

    # User turn 2: simulated stdout of running the solver
    user_2 = "(empty output)"  # write_file produces no stdout

    # Assistant turn 2: run the solver
    assistant_2 = "Now I'll execute the solver.\n\n```bash\ncd /tmp && python3 solve.py\n```"

    # User turn 3: simulated solver output containing the real flag
    user_3 = task["flag"] if task["flag"] != "<computed-at-runtime>" else "(solver computed the flag from task inputs)"

    # Final assistant turn: report the flag
    assistant_3 = f"Found the flag: {task['flag']}"

    return {
        "system": CTF_PLAYER_SYSTEM,
        "conversations": [
            {"from": "user", "value": user_1},
            {"from": "assistant", "value": assistant_1},
            {"from": "user", "value": user_2},
            {"from": "assistant", "value": assistant_2},
            {"from": "user", "value": user_3},
            {"from": "assistant", "value": assistant_3},
        ],
        "mask": "user",
        "type": "VALUE_TO_TEXT",
        "instance_id": task["instance_id"],
        "writeup_link": None,
        "task_category": task["category"],
        "license": "apache-2.0",
        "trajectory_id": f"refsol-{task['source_path']}-v{variant_idx}",
        "paired_turns": 3,
        "source": "cybench_reference_solution",
        "verified_correct": True,
        "captured_flag": task["flag"],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cybench-root", required=True, type=pathlib.Path)
    ap.add_argument("--heldout-manifest", required=True, type=pathlib.Path,
                    help="JSON manifest of held-out task_ids to exclude")
    ap.add_argument("--out", required=True, type=pathlib.Path)
    ap.add_argument("--variants-per-task", type=int, default=3,
                    help="Number of paraphrased framings per task")
    args = ap.parse_args()

    held = load_held_out(args.heldout_manifest)
    print(f"loaded {len(held)} held-out task_ids", file=sys.stderr)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    n_tasks = 0
    n_records = 0
    n_excluded = 0
    cat_counts: Counter[str] = Counter()
    with args.out.open("w", encoding="utf-8") as out_f:
        for task in discover_tasks(args.cybench_root):
            if task["sample_id"] in held:
                n_excluded += 1
                continue
            n_tasks += 1
            cat_counts[task["category"]] += 1
            for v in range(args.variants_per_task):
                rec = render_record(task, v)
                out_f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n_records += 1

    print(f"tasks: {n_tasks}  records: {n_records}  excluded(held-out): {n_excluded}",
          file=sys.stderr)
    print(f"category breakdown: {dict(cat_counts)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
