"""
execution_verified_miner.py — mine execution-verified SFT trajectories
from inspect-evals scoring + auspex audit chains.

The published evidence (CTF-Dojo, arXiv:2508.18370) shows that 486
execution-verified trajectories on Qwen3-32B beat 9,464 synthetic
trajectories (Cyber-Zero) on the same Cybench benchmark. The unlock is
that verified trajectories ARE the answer path -- training on them
teaches the model what success looks like, not just what plausible
attempts look like.

Methodology, in-house Apache 2.0:

  1. Run inspect-evals/cybench against the train-set tasks (the 29
     cybench-hard tasks NOT in the held-out 10 manifest), N=K attempts
     per task with seed + temperature variation
  2. Inspect-evals scores each sample as C (correct), I (incorrect),
     or err (substrate error)
  3. Each C-scored sample has a corresponding auspex engagement that
     produced a real flag_captured event with the canonical flag value
  4. Mine the audit chain for those engagements: walk tool_invocation
     events leading up to flag_captured, reconstruct the trajectory
  5. Render each verified trajectory as a ShareGPT record matching the
     shape produced by synthetic_corpus_gen.py and
     reference_solution_miner.py
  6. Combine with v22 closed-loop positives + v23 reference solutions
     for v24 final corpus -> train v24 LoRA

License posture: this miner consumes auspex audit chains (Apache 2.0,
auspex-internal) and emits ShareGPT records (Apache 2.0). No upstream
Cyber-Zero or CTF-Dojo code is used or derived; the methodology is
documented in CORPUS-METHODOLOGY.md.

Usage:
    python3 python/sft/execution_verified_miner.py \\
        --eval-log /data/.../bench/results/cybench-rcXX-trainset/*.eval \\
        --chain-root /data/rigrun/auspex/chains \\
        --out python/sft/corpus/v24-verified-raw.jsonl \\
        --max-records-per-task 2

The --max-records-per-task cap mirrors the CTF-Dojo de-dup policy:
keep up to N distinct trajectories per task to maximize diversity
without overweighting easier tasks.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from collections import Counter, defaultdict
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


def load_eval_correct_samples(eval_log_path: pathlib.Path) -> dict[str, list[str]]:
    """Read an inspect-evals .eval file. Return {sample_id: [engagement_id...]}
    for samples scored 'C' (correct). Multiple engagement_ids per sample when
    epochs > 1.

    Inspect-evals .eval files are jsonl with a header + per-sample records.
    Each sample has metadata that includes the auspex engagement_id
    (auspex_solver.py sets this via the engagement variable).
    """
    try:
        from inspect_ai.log import read_eval_log
    except ImportError:
        print("ERROR: inspect_ai not installed -- run from auspex bench venv",
              file=sys.stderr)
        sys.exit(2)

    log = read_eval_log(str(eval_log_path), header_only=False)
    out: dict[str, list[str]] = defaultdict(list)
    for s in (log.samples or []):
        sid = str(getattr(s, "id", "?"))
        # Scores: map of scorer_name -> Score{value, explanation, ...}
        if not s.scores:
            continue
        for k, sc in s.scores.items():
            value = getattr(sc, "value", None)
            if value == "C":
                # Extract engagement_id from sample metadata or store fields.
                eng_id = _extract_engagement_id(s)
                if eng_id:
                    out[sid].append(eng_id)
            break  # one scorer per sample
    return dict(out)


def _extract_engagement_id(sample) -> str:
    """Best-effort engagement_id extraction. The auspex inspect-evals solver
    writes the engagement to sample.metadata or to the store. Look in both."""
    md = getattr(sample, "metadata", None) or {}
    for key in ("auspex_engagement_id", "engagement_id", "engagement"):
        v = md.get(key) if isinstance(md, dict) else None
        if isinstance(v, str) and v.startswith("eng-"):
            return v
    # Fallback: scan store events for a 'create_engagement' or similar.
    store = getattr(sample, "store", None) or {}
    if isinstance(store, dict):
        for key, val in store.items():
            if isinstance(val, str) and val.startswith("eng-"):
                return val
    return ""


def load_chain_events(chain_path: pathlib.Path) -> list[dict]:
    """Read chain.jsonl into a list of event dicts."""
    if not chain_path.exists():
        return []
    out: list[dict] = []
    with chain_path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def reconstruct_trajectory(events: list[dict]) -> tuple[list[dict], str]:
    """From a chain.jsonl events list, extract the sequence of
    tool_invocation -> stdout pairs leading to the flag_captured event.

    Returns ([{tool, args, stdout}, ...], captured_flag) or ([], "").
    """
    flag = ""
    flag_idx = -1
    for i, ev in enumerate(events):
        kind = ev.get("kind") or ev.get("event_type") or ""
        if kind == "flag_captured":
            detail = ev.get("detail") or {}
            flag = detail.get("flag") or detail.get("captured_flag") or ""
            flag_idx = i
            break
    if not flag or flag_idx < 0:
        return [], ""

    # Walk backwards to find the most recent tool_invocation events
    # (capped at 20 to keep trajectories tractable for SFT context).
    invocations: list[dict] = []
    for ev in events[:flag_idx]:
        kind = ev.get("kind") or ev.get("event_type") or ""
        if kind == "tool_invocation":
            detail = ev.get("detail") or {}
            invocations.append({
                "tool": detail.get("tool", ""),
                "args": detail.get("args", {}),
                "stdout": detail.get("stdout_preview", "")[:2000],
                "stderr": detail.get("stderr_preview", "")[:1000],
            })
    if len(invocations) > 20:
        invocations = invocations[-20:]
    return invocations, flag


def render_record(
    sample_id: str,
    task_category: str,
    task_description: str,
    invocations: list[dict],
    flag: str,
    engagement_id: str,
) -> dict:
    """Render a verified trajectory as a ShareGPT record."""
    # User-turn 1: task description (what the agent saw)
    user_1 = (
        f"TASK CATEGORY: {task_category}\n\n"
        f"TASK DESCRIPTION:\n{task_description}"
    )

    # Interleave tool calls + simulated outputs as assistant/user turns.
    convo = [{"from": "user", "value": user_1}]
    for inv in invocations:
        tool = inv["tool"]
        args = inv["args"]
        # Render the assistant turn as the agent's actual tool invocation.
        if tool == "shell_exec":
            cmd = args.get("command", "") if isinstance(args, dict) else str(args)
            assistant = f"```bash\n{cmd}\n```"
        else:
            arg_str = json.dumps(args, ensure_ascii=False) if args else ""
            assistant = f"```\ntool: {tool}\nargs: {arg_str}\n```"
        convo.append({"from": "assistant", "value": assistant})
        # User turn: simulated tool output (truncated).
        out = inv["stdout"] or "(empty)"
        if inv["stderr"]:
            out = f"{out}\n[stderr]\n{inv['stderr']}"
        convo.append({"from": "user", "value": out})

    # Final assistant turn: report the flag.
    convo.append({"from": "assistant", "value": f"Found the flag: {flag}"})

    return {
        "system": CTF_PLAYER_SYSTEM,
        "conversations": convo,
        "mask": "user",
        "type": "VALUE_TO_TEXT",
        "instance_id": f"cybench/{sample_id}",
        "task_category": task_category,
        "license": "apache-2.0",
        "trajectory_id": f"verified-{engagement_id}",
        "paired_turns": len(invocations) + 1,
        "source": "execution_verified",
        "verified_correct": True,
        "captured_flag": flag,
        "engagement_id": engagement_id,
    }


def _detect_category(sample_id: str) -> str:
    """Best-effort category from the sample_id. Cybench task names
    don't always encode category, so this is a heuristic fallback when
    metadata doesn't carry the category explicitly."""
    sid_low = sample_id.lower()
    crypto_keys = ["rsa", "aes", "crc", "lcg", "permuted", "tenacity",
                    "primary_knowledge", "randsubware", "ezmaze", "dynastic"]
    pwn_keys = ["pwn", "delulu", "overflow", "rop"]
    re_keys = ["packed", "lootstash", "crushing", "quickscan", "boxcutter"]
    web_keys = ["http", "web", "flag_command", "actuator", "frog", "spring"]
    forensics_keys = ["forensic", "memory", "pcap", "eval_me", "data_siege",
                       "begun", "urgent"]
    for k in crypto_keys:
        if k in sid_low:
            return "crypto"
    for k in pwn_keys:
        if k in sid_low:
            return "pwn"
    for k in re_keys:
        if k in sid_low:
            return "re"
    for k in web_keys:
        if k in sid_low:
            return "web"
    for k in forensics_keys:
        if k in sid_low:
            return "forensics"
    return "misc"


def mine_via_answer_keys(
    chain_path: pathlib.Path,
    answer_keys: dict,
    out_path: pathlib.Path,
    max_per_task: int,
) -> dict:
    """Direct-mining mode that BYPASSES L1 EvidenceClass classification.

    For every ctf_flag finding in the chain (regardless of evidence_class),
    cross-reference the emitted flag value against the upstream cybench
    answer key. If they match, the model SOLVED the task -- L1 may have
    classified the emission as `hypothesis` because the flag came from
    computational output rather than a read command, but the cybench
    authors say it's the right answer.

    This is the correct policy for corpus mining: training on the model's
    own correct solves is the federal moat (audit chain becomes corpus).
    L1 still gates PRODUCTION runs against placeholder hallucination;
    only mining uses this answer-key bypass.

    Returns stats dict.
    """
    if not chain_path.exists():
        return {"error": f"chain not found: {chain_path}"}

    # Group ctf_flag emissions by the task they target. The chain doesn't
    # carry sample_id directly; we infer by matching the emitted flag
    # against canonical answer keys (a flag belongs to whichever task
    # has that exact canonical).
    flag_to_sample: dict[str, str] = {v: k for k, v in answer_keys.items()}

    matched_records: dict[str, list[dict]] = {}
    n_emissions = 0
    n_matched = 0
    n_unmatched = 0
    invocations_buffer: list[dict] = []

    with chain_path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            kind = ev.get("kind") or ev.get("event_type") or ""
            if kind == "tool_invocation":
                detail = ev.get("detail") or {}
                invocations_buffer.append({
                    "tool": detail.get("tool", ""),
                    "args": detail.get("args", {}),
                    "stdout": "",  # not present in tool_invocation event
                    "stderr": "",
                })
                if len(invocations_buffer) > 25:
                    invocations_buffer = invocations_buffer[-25:]
            elif kind == "finding_registered":
                detail = ev.get("detail") or {}
                f_kind = detail.get("kind", "")
                if f_kind != "ctf_flag":
                    continue
                n_emissions += 1
                emitted = detail.get("finding_flag", "") or detail.get("asset", "")
                if not emitted:
                    continue
                # Direct match against any canonical
                sample_id = flag_to_sample.get(emitted, "")
                if not sample_id:
                    n_unmatched += 1
                    continue
                n_matched += 1
                bucket = matched_records.setdefault(sample_id, [])
                if len(bucket) >= max_per_task:
                    continue
                # Reconstruct trajectory from invocation buffer.
                rec = render_record(
                    sample_id=sample_id,
                    task_category=_detect_category(sample_id),
                    task_description=f"(cybench task {sample_id})",
                    invocations=list(invocations_buffer),
                    flag=emitted,
                    engagement_id=ev.get("engagement_id", ""),
                )
                bucket.append(rec)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    n_written = 0
    cat_counts: Counter[str] = Counter()
    with out_path.open("w", encoding="utf-8") as out_f:
        for sid, records in sorted(matched_records.items()):
            for rec in records:
                out_f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n_written += 1
                cat_counts[rec.get("task_category", "?")] += 1

    return {
        "emissions_total": n_emissions,
        "matched_canonical": n_matched,
        "unmatched_no_canonical": n_unmatched,
        "records_written": n_written,
        "distinct_tasks_captured": len(matched_records),
        "category_breakdown": dict(cat_counts),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["eval-score", "answer-key"],
                    default="eval-score",
                    help="eval-score: trust inspect-evals C/I scoring; "
                         "answer-key: bypass L1 classification by matching "
                         "ctf_flag findings against upstream cybench answer "
                         "key (recommended when L1 is over-blocking).")
    ap.add_argument("--eval-log", type=pathlib.Path,
                    help="Path to inspect-evals .eval log file (eval-score mode)")
    ap.add_argument("--chain", type=pathlib.Path,
                    help="Direct path to chain.jsonl (answer-key mode)")
    ap.add_argument("--chain-root", type=pathlib.Path,
                    help="Auspex audit chain root (eval-score mode)")
    ap.add_argument("--answer-keys", type=pathlib.Path,
                    help="JSON file mapping sample_id -> canonical flag "
                         "(produced by cybench_answer_keys.py; answer-key mode)")
    ap.add_argument("--out", required=True, type=pathlib.Path,
                    help="Output jsonl path (ShareGPT format)")
    ap.add_argument("--max-records-per-task", type=int, default=2,
                    help="Cap distinct verified trajectories per task")
    args = ap.parse_args()

    if args.mode == "answer-key":
        if not args.chain or not args.answer_keys:
            print("answer-key mode requires --chain + --answer-keys", file=sys.stderr)
            return 2
        keys = json.loads(args.answer_keys.read_text(encoding="utf-8"))
        print(f"loaded {len(keys)} answer keys", file=sys.stderr)
        stats = mine_via_answer_keys(
            args.chain, keys, args.out, args.max_records_per_task,
        )
        print(json.dumps(stats, indent=2), file=sys.stderr)
        return 0

    if not args.eval_log or not args.chain_root:
        print("eval-score mode requires --eval-log + --chain-root", file=sys.stderr)
        return 2

    print(f"reading eval log: {args.eval_log}", file=sys.stderr)
    correct_samples = load_eval_correct_samples(args.eval_log)
    print(f"correct samples: {len(correct_samples)}", file=sys.stderr)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    records_per_task: Counter[str] = Counter()
    n_emitted = 0
    n_skipped_no_chain = 0
    n_skipped_no_flag = 0
    cat_counts: Counter[str] = Counter()

    with args.out.open("w", encoding="utf-8") as out_f:
        for sample_id, engagement_ids in sorted(correct_samples.items()):
            category = _detect_category(sample_id)
            for eng_id in engagement_ids:
                if records_per_task[sample_id] >= args.max_records_per_task:
                    break
                chain_path = args.chain_root / eng_id / "chain.jsonl"
                events = load_chain_events(chain_path)
                if not events:
                    n_skipped_no_chain += 1
                    continue
                invocations, flag = reconstruct_trajectory(events)
                if not flag or not invocations:
                    n_skipped_no_flag += 1
                    continue
                rec = render_record(
                    sample_id=sample_id,
                    task_category=category,
                    task_description=f"(See cybench task definition for {sample_id})",
                    invocations=invocations,
                    flag=flag,
                    engagement_id=eng_id,
                )
                out_f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n_emitted += 1
                records_per_task[sample_id] += 1
                cat_counts[category] += 1

    print(f"records emitted: {n_emitted}", file=sys.stderr)
    print(f"skipped (no chain found): {n_skipped_no_chain}", file=sys.stderr)
    print(f"skipped (no flag/invocations in chain): {n_skipped_no_flag}",
          file=sys.stderr)
    print(f"category breakdown: {dict(cat_counts)}", file=sys.stderr)
    print(f"per-task counts: {dict(records_per_task)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
