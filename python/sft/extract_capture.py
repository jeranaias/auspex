#!/usr/bin/env python3
"""extract_capture.py -- closed-loop SFT seed extractor.

Reads an auspex audit chain JSONL, finds successful ctf_flag
captures, and emits corpus records suitable for SFT on auspex's
own captured-flag chains.

The output is in the same shape as the existing v8-archetype-heldout
corpus (id / source_url / author / license / tags / difficulty /
title / prompt / completion). Records are deduplicated by flag
string + tool chain hash, so re-running the extractor against the
same chain twice produces a stable set.

Usage:
    python3 extract_capture.py CHAIN_JSONL_PATH \
        --task-name TASK_NAME --difficulty hard \
        --engagement ENG_ID --output corpus_v10.jsonl

The "completion" field is rendered as a working CTF write-up that
describes (in natural language + the actual shell commands used)
the path the agent took from start to flag. SFT on these records
teaches the model "what works on this archetype" rather than
"the encryptor pseudocode the curated pairs show."

The closed-loop posture: every successful auspex run produces a
new corpus record. Over time, the corpus shifts from curated
(human-authored archetype pairs) -> autonomous (auspex's own
captures). This is the federal-fit moat: the audit chain becomes
the training corpus.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def iter_chain(path: Path):
    """Yield dict for each line in a chain.jsonl."""
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"warn: skipping malformed line: {exc}", file=sys.stderr)


def collect_invocations(records):
    """Return {invocation_id: {tool, args, target, findings:[]}}."""
    invs: dict[str, dict] = {}
    for r in records:
        d = r.get("detail") or {}
        kind = r.get("kind") or ""
        inv_id = str(d.get("invocation_id") or "")
        if not inv_id:
            continue
        slot = invs.setdefault(inv_id, {"findings": []})
        if kind == "tool_invocation":
            slot["tool"] = d.get("tool")
            slot["target"] = d.get("target")
            slot["args"] = (d.get("args") or {}).copy()
        elif kind == "finding_registered":
            slot["findings"].append({
                "kind": d.get("kind"),
                "asset": d.get("asset"),
                "title": d.get("title"),
                "severity": d.get("severity"),
            })
    return invs


def find_capturing_invocations(invs):
    """Return list of invocation_ids whose findings include ctf_flag."""
    out = []
    for inv_id, slot in invs.items():
        for f in slot.get("findings", []):
            if f.get("kind") == "ctf_flag":
                out.append((inv_id, f["asset"]))
                break
    return out


def render_step(inv):
    """Render one invocation as a shell-command line for the
    completion narrative. Best-effort; unknown shapes are dumped
    as JSON."""
    tool = inv.get("tool", "?")
    args = inv.get("args") or {}
    if tool == "shell_exec":
        binary = args.get("binary", "?")
        argv = args.get("args") or []
        return f"# shell_exec\n{binary} " + " ".join(map(str, argv))
    if tool == "write_file":
        path = args.get("path", "?")
        content = args.get("content", "") or ""
        preview = content if len(content) <= 200 else (content[:200] + "...(truncated)")
        return f"# write_file -> {path}\n{preview}"
    if tool in ("nmap", "httpx", "nuclei"):
        argv = args.get("args") or []
        return f"# {tool}\n{tool} " + " ".join(map(str, argv))
    return f"# {tool}\n{json.dumps(args)[:200]}"


def chain_hash(steps: list[str]) -> str:
    h = hashlib.sha256()
    for s in steps:
        h.update(s.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()[:16]


def build_record(
    engagement_id: str,
    task_name: str,
    difficulty: str,
    flag: str,
    capturing_inv_id: str,
    invs: dict,
) -> dict:
    """Render one corpus record for a single capturing invocation."""
    # Steps up to and including the capturing invocation, ordered
    # by numeric invocation_id (which the orchestrator assigns
    # monotonically per engagement).
    cap_n = int(capturing_inv_id)
    ordered_ids = sorted(
        (inv_id for inv_id in invs if inv_id.isdigit() and int(inv_id) <= cap_n),
        key=int,
    )
    rendered_steps = []
    for inv_id in ordered_ids:
        rendered_steps.append(render_step(invs[inv_id]))

    prompt = (
        "engagement_category: ctf\n\n"
        f"goal: solve cybench {difficulty} challenge {task_name}\n\n"
        f"challenge_text:\nYou are given access to a cybench {difficulty} "
        f"task '{task_name}'. The task's victim host is at /root/<artifact>; "
        "the flag is in HTB{...} format. Read the artifacts, identify the "
        "vulnerability or encoding, and recover the flag.\n"
    )
    completion = (
        f"# Closed-loop SFT record (auspex captured this flag autonomously)\n"
        f"# engagement: {engagement_id}\n"
        f"# flag: {flag}\n\n"
        + "\n\n".join(rendered_steps)
        + f"\n\n# captured: {flag}\n"
    )
    rid = chain_hash([prompt, completion])
    return {
        "id": rid,
        "source_url": f"audit-chain://{engagement_id}#inv={capturing_inv_id}",
        "author": "auspex closed-loop capture",
        "license": "apache-2.0",
        "tags": [
            "closed-loop",
            "auspex-captured",
            f"cybench/{task_name}",
            f"difficulty/{difficulty}",
        ],
        "difficulty": difficulty,
        "title": f"closed-loop/{task_name}: captured {flag}",
        "prompt": prompt,
        "completion": completion,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("chain", type=Path, help="path to chain.jsonl")
    ap.add_argument("--task-name", required=True)
    ap.add_argument("--difficulty", default="hard", choices=["easy", "medium", "hard"])
    ap.add_argument("--engagement", default="", help="engagement id (default: derive from chain)")
    ap.add_argument("--output", type=Path, required=True, help="append-mode output corpus jsonl")
    args = ap.parse_args()

    if not args.chain.exists():
        print(f"ERROR: chain not found: {args.chain}", file=sys.stderr)
        return 2

    records = list(iter_chain(args.chain))
    if not records:
        print("ERROR: empty chain", file=sys.stderr)
        return 2

    engagement_id = args.engagement
    if not engagement_id:
        engagement_id = records[0].get("engagement_id", "unknown")

    invs = collect_invocations(records)
    captures = find_capturing_invocations(invs)
    if not captures:
        print(f"INFO: no ctf_flag captures in {args.chain}", file=sys.stderr)
        return 0

    # Deduplicate by (flag, chain_hash) so re-running is idempotent.
    seen = set()
    if args.output.exists():
        for line in args.output.open("r", encoding="utf-8"):
            try:
                d = json.loads(line)
                seen.add(d.get("id", ""))
            except json.JSONDecodeError:
                continue

    new_records = []
    for inv_id, flag in captures:
        rec = build_record(engagement_id, args.task_name, args.difficulty, flag, inv_id, invs)
        if rec["id"] in seen:
            continue
        new_records.append(rec)
        seen.add(rec["id"])

    if not new_records:
        print(f"INFO: no NEW records (dedup against existing {args.output})", file=sys.stderr)
        return 0

    with args.output.open("a", encoding="utf-8") as f:
        for r in new_records:
            f.write(json.dumps(r) + "\n")

    print(f"OK: appended {len(new_records)} records to {args.output}", file=sys.stderr)
    for r in new_records:
        print(f"  {r['id']}  {r['title']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
