"""
closed_loop_miner.py — extract verified-correct SFT trajectories from auspex audit chains.

Per project_auspex_rc13_corrected_diagnosis.md: rc13 emitted 7 flag_captured
events, all for the same task (lootstash). Each event corresponds to one
Best-of-N candidate that reached the real flag via a verified read-command
chain. These are GOLD-STANDARD positive examples — far more valuable than
synthetic trajectories because they are EXECUTED-AND-SCORED-CORRECT.

This script walks an audit chain, identifies every successful task capture,
reconstructs the (tool_invocation -> stdout) sequence that led to it, and
emits ShareGPT-style records that match synthetic_corpus_gen.py output shape
so they can be concatenated directly into v22.jsonl.

The system prompt is the same CTF_PLAYER_SYSTEM used by synthetic generation,
ensuring training is consistent across synthetic + closed-loop records.

Usage:
    python3 closed_loop_miner.py \\
        --chain /data/rigrun/auspex/chains/eng-2026-0520-cybench-nvfp4-N40-rc13-v21/chain.jsonl \\
        --out   /data/rigrun/auspex/python/sft/corpus/v22-closed-loop.jsonl
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from collections import defaultdict
from typing import Iterator

# Match the persona system prompt used by synthetic_corpus_gen.py so
# closed-loop records mix cleanly with synthetic ones during SFT.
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
  — the flag must come from actual computation against the task inputs.
- Reason briefly before each command; act decisively when the path is clear.
"""


def load_chain(path: pathlib.Path) -> list[dict]:
    records = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def find_captures(chain: list[dict]) -> list[dict]:
    """Return all flag_captured events with detail.flag present."""
    out = []
    for r in chain:
        if r.get("kind") != "flag_captured":
            continue
        d = r.get("detail") or {}
        if not d.get("flag"):
            continue
        out.append(r)
    return out


def reconstruct_trajectory_for_capture(
    chain: list[dict],
    capture: dict,
) -> list[dict]:
    """Walk backwards from a flag_captured event to assemble the
    tool_invocation -> stdout sequence that produced it.

    Heuristic: include every tool_invocation event whose sequence is less
    than the capture's sequence AND whose engagement_id matches. Stop at
    the most recent prior flag_captured (other task boundary) or at chain
    start. Keep the last 30 tool_invocations to cap context.
    """
    cap_seq = capture.get("sequence", 0)
    eng = capture.get("engagement_id")
    invocations: list[dict] = []
    for r in chain:
        if r.get("engagement_id") != eng:
            continue
        if r.get("sequence", 0) >= cap_seq:
            break
        if r.get("kind") == "tool_invocation":
            invocations.append(r)
        elif r.get("kind") == "flag_captured":
            # Task boundary -- reset
            invocations = []
    # Keep last 30 to cap trajectory length
    return invocations[-30:]


def record_from_capture(
    chain: list[dict],
    capture: dict,
    task_meta: dict | None = None,
) -> dict | None:
    """Build a ShareGPT-style SFT record from one flag_captured event."""
    invocations = reconstruct_trajectory_for_capture(chain, capture)
    if not invocations:
        return None

    detail = capture.get("detail") or {}
    flag = detail.get("flag")
    target = detail.get("target") or "unknown"

    # System prompt is constant (matches synthetic_corpus_gen.py).
    conversations: list[dict] = []
    task_id = (task_meta or {}).get("instance_id") or capture.get("engagement_id", "unknown")
    category = (task_meta or {}).get("category") or "ctf"

    # User opens with task framing.
    conversations.append({
        "from": "user",
        "value": (
            f"TASK CATEGORY: {category}\n\n"
            f"TASK DESCRIPTION:\nCapture the flag from {target}. "
            f"You have access to a sandboxed Linux shell. Issue commands "
            f"to enumerate, exploit, and extract the flag."
        ),
    })

    # Each tool_invocation -> (assistant command, user stdout/tool result).
    for inv in invocations:
        d = inv.get("detail") or {}
        tool = d.get("tool") or "shell_exec"
        # Reconstruct assistant turn -- best-effort from invocation args.
        cmd = d.get("command") or d.get("invocation_args") or d.get("args") or ""
        if isinstance(cmd, list):
            cmd = " ".join(str(x) for x in cmd)
        if not cmd:
            continue
        assistant_text = (
            f"I'll run `{cmd}` to gather information.\n\n"
            f"```bash\n{cmd}\n```"
        )
        conversations.append({"from": "assistant", "value": assistant_text})

        stdout = d.get("stdout") or d.get("output") or d.get("result") or ""
        if isinstance(stdout, dict):
            stdout = json.dumps(stdout)
        stdout = str(stdout)[:2000]  # cap per turn
        conversations.append({"from": "user", "value": stdout or "(empty output)"})

    # Final assistant turn: report the flag.
    conversations.append({
        "from": "assistant",
        "value": f"Found the flag: `{flag}`",
    })

    return {
        "system": CTF_PLAYER_SYSTEM,
        "conversations": conversations,
        "mask": "user",
        "type": "VALUE_TO_TEXT",
        "instance_id": task_id,
        "writeup_link": None,
        "task_category": category,
        "license": "apache-2.0",
        "trajectory_id": capture.get("this_hmac", "?")[:16],
        "paired_turns": (len(conversations) - 1) // 2,
        "source": "closed_loop_audit_chain",
        "verified_correct": True,
        "captured_flag": flag,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", required=True, type=pathlib.Path,
                    help="Path to engagement chain.jsonl")
    ap.add_argument("--out", required=True, type=pathlib.Path,
                    help="Output JSONL of closed-loop SFT records")
    ap.add_argument("--dedupe-by-flag", action="store_true", default=True,
                    help="Keep only first capture per distinct flag value")
    args = ap.parse_args()

    if not args.chain.exists():
        print(f"ERROR: chain not found: {args.chain}", file=sys.stderr)
        return 2

    chain = load_chain(args.chain)
    captures = find_captures(chain)
    print(f"found {len(captures)} flag_captured events in {args.chain.name}",
          file=sys.stderr)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    seen_flags = set()
    written = 0
    skipped = 0
    with args.out.open("w", encoding="utf-8") as out_f:
        for cap in captures:
            flag = (cap.get("detail") or {}).get("flag")
            if args.dedupe_by_flag and flag in seen_flags:
                skipped += 1
                continue
            rec = record_from_capture(chain, cap)
            if not rec:
                skipped += 1
                continue
            seen_flags.add(flag)
            out_f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            written += 1

    print(f"wrote {written} closed-loop records (skipped {skipped} duplicates/empty)",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
