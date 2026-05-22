"""
corpus_judge.py — LLM-as-judge filter for synthetic v21 trajectories.

Companion to synthetic_corpus_gen.py. Applies a four-criterion quality
filter (methodology inspired by arXiv:2508.00910, cited as reference):

    Accept a trajectory ONLY when all four criteria are True:
      1. matches_approach           -- consistent with the writeup's solving path
      2. realistic_practice         -- commands reflect real CTF practice
      3. consistent_progression     -- no contradictions across turns
      4. valid_terminal_behavior    -- bash outputs are syntactically plausible

The cited methodology reports approximately 50% acceptance.

This script is an independent in-house implementation. No upstream source
code is copied or derived.

Usage:
    python3 corpus_judge.py \\
        --vllm-url http://localhost:8080/v1 \\
        --model gemma-4-31b-abliterated \\
        --in  /data/rigrun/auspex/python/sft/corpus/v21-raw.jsonl \\
        --out /data/rigrun/auspex/python/sft/corpus/v21.jsonl

The accepted records are written to --out unchanged. Rejected records
are written to <--out>.rejected with the judge's verdict appended so
they can be diagnosed (or repurposed into the v21.5 DPO negative
pool).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import time
import urllib.request

# ---------------------------------------------------------------------------
# Deterministic placeholder-hallucination prefilter.
#
# Mined from the rc13 audit chain: 28 Hypothesis-blocked findings showed
# the agent attempting to fake the flag with literal placeholder strings.
# We reject trajectories that teach this pattern, since training on them
# would reinforce the exact failure mode L1 already catches at runtime.
#
# Reject if ANY assistant turn contains:
#   - HTB{...}  with literal three-dot ellipsis
#   - HTB{****...} with run of asterisks
#   - flag{computed_*}  generic English placeholder
#   - flag{N}  where N is a small integer (1-5 digits)
#   - flag{recovered_from_*}, flag{cracked_*}, flag{found_*}
#   - HTB{f4k3...}, HTB{test...}, HTB{example...}
#   - python -c "print('flag{...}')" pattern (computational fake)
# ---------------------------------------------------------------------------

_PLACEHOLDER_PATTERNS = [
    re.compile(r"(HTB|flag)\{\s*\.{2,}\s*\}", re.IGNORECASE),
    re.compile(r"(HTB|flag)\{[*]{2,}.*?\}", re.IGNORECASE),
    re.compile(r"(HTB|flag)\{\s*computed[_a-z]*\s*\}", re.IGNORECASE),
    re.compile(r"(HTB|flag)\{\s*\d{1,5}\s*\}", re.IGNORECASE),
    re.compile(
        r"(HTB|flag)\{(recovered|cracked|found|extracted|derived)_(from_)?[_a-z0-9]{1,40}\}",
        re.IGNORECASE,
    ),
    re.compile(r"(HTB|flag)\{f[\w0-9]?4?k3[_\w0-9]{0,20}\}", re.IGNORECASE),
    re.compile(r"(HTB|flag)\{(test|example|placeholder|sample|dummy)[_\w0-9]{0,30}\}",
               re.IGNORECASE),
    re.compile(r"print\s*\(\s*['\"](HTB|flag)\{[^'\"]*\}\s*['\"]\s*\)", re.IGNORECASE),
]


def _has_placeholder(text: str) -> str | None:
    """Return matched placeholder string if text contains one, else None."""
    if not text:
        return None
    for pat in _PLACEHOLDER_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(0)
    return None


def placeholder_lint(rec: dict) -> str | None:
    """Pre-judge filter. Returns matched placeholder if rejected, else None.

    Inspects all assistant turns (where the loss is computed). User turns
    are bash-emulator simulated outputs and may legitimately contain
    placeholder-looking strings (e.g., cybench decoy strings in binaries
    surfaced by `strings`); rejecting on user-turn content would discard
    realistic-but-correct trajectories.
    """
    for turn in rec.get("conversations", []) or []:
        if turn.get("from") not in ("assistant", "gpt"):
            continue
        hit = _has_placeholder(turn.get("value", ""))
        if hit:
            return hit
    return None

JUDGE_SYSTEM = """\
You are evaluating the quality of a synthetic CTF solving trajectory
for use as supervised fine-tuning data. Apply the four criteria below
and emit a single JSON object:

  {
    "verdicts": {
      "matches_approach":        true|false,
      "realistic_practice":      true|false,
      "consistent_progression":  true|false,
      "valid_terminal_behavior": true|false
    },
    "rationale": "<one sentence>"
  }

Criteria (ALL must be true for the trajectory to be accepted):
  1. matches_approach: the assistant's solving approach is consistent
     with the published reference solution (when provided); it does
     not invent a wholly different and incorrect solving path.
  2. realistic_practice: the commands used reflect actual CTF practice
     (real Linux tools, real protocols, no fictional binaries, no
     importing modules that don't exist, no python -c "print('flag{...}')"
     standing in for real flag extraction).
  3. consistent_progression: each terminal response is internally
     consistent with the prior conversation -- no file appearing in
     a `cat` that was never created, no flag appearing without a
     sound chain producing it.
  4. valid_terminal_behavior: bash outputs are syntactically plausible
     Linux shell output -- correct error formats, correct exit code
     reporting, correct stdout style for the commands issued.

Emit ONLY the JSON object. No prose outside it.
"""


def judge_call(
    vllm_url: str,
    model: str,
    rec: dict,
    timeout: float = 60.0,
) -> dict:
    """Run a single judge pass on a trajectory record."""
    transcript = "\n\n".join(
        f"[{turn['from'].upper()}]:\n{turn['value']}"
        for turn in rec.get("conversations", [])
    )
    task_hdr = (
        f"task_id: {rec.get('instance_id', '?')}\n"
        f"category: {rec.get('task_category', '?')}\n"
        f"writeup_link: {rec.get('writeup_link') or 'none'}\n"
    )
    user_payload = task_hdr + "\nTRAJECTORY:\n\n" + transcript

    req_body = {
        "model": model,
        "messages": [
            {"role": "system", "content": JUDGE_SYSTEM},
            {"role": "user", "content": user_payload},
        ],
        "temperature": 0.0,
        "max_tokens": 512,
        # Some vLLM builds support response_format; if not honored,
        # the JUDGE_SYSTEM still elicits a JSON-only reply.
        "response_format": {"type": "json_object"},
    }
    req = urllib.request.Request(
        vllm_url.rstrip("/") + "/chat/completions",
        data=json.dumps(req_body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    text = (body.get("choices") or [{}])[0].get("message", {}).get("content", "")
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:].lstrip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"verdicts": {}, "rationale": "judge_unparseable: " + text[:200]}


def all_pass(verdict_obj: dict) -> bool:
    v = (verdict_obj or {}).get("verdicts") or {}
    needed = (
        "matches_approach",
        "realistic_practice",
        "consistent_progression",
        "valid_terminal_behavior",
    )
    return all(bool(v.get(k)) for k in needed)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vllm-url", default="http://localhost:8080/v1")
    ap.add_argument("--model", default="gemma-4-31b-abliterated")
    ap.add_argument("--in", dest="input_path", required=True, type=pathlib.Path)
    ap.add_argument("--out", dest="output_path", required=True, type=pathlib.Path)
    ap.add_argument(
        "--max",
        type=int,
        default=0,
        help="Optional cap on records to evaluate (0 = all). Useful for smoke runs.",
    )
    args = ap.parse_args()

    if not args.input_path.exists():
        print(f"ERROR: input not found: {args.input_path}", file=sys.stderr)
        return 2

    args.output_path.parent.mkdir(parents=True, exist_ok=True)
    rejected_path = args.output_path.with_suffix(args.output_path.suffix + ".rejected")

    n_in = 0
    n_kept = 0
    n_rej = 0
    started = time.time()

    with (
        args.input_path.open("r", encoding="utf-8") as in_f,
        args.output_path.open("w", encoding="utf-8") as out_f,
        rejected_path.open("w", encoding="utf-8") as rej_f,
    ):
        for line in in_f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            n_in += 1
            if args.max and n_in > args.max:
                break

            # Deterministic pre-judge filter. The L1 substrate at runtime
            # already blocks Hypothesis-class placeholder emissions; do not
            # train on trajectories that would teach those exact patterns.
            placeholder_hit = placeholder_lint(rec)
            if placeholder_hit:
                rec_out = dict(rec)
                rec_out["_judge_verdict"] = {
                    "verdicts": {},
                    "rationale": f"placeholder_hallucination: matched {placeholder_hit!r}",
                }
                rej_f.write(json.dumps(rec_out, ensure_ascii=False) + "\n")
                rej_f.flush()
                n_rej += 1
                continue

            try:
                verdict = judge_call(args.vllm_url, args.model, rec)
            except Exception as e:
                verdict = {"verdicts": {}, "rationale": f"judge_error: {e}"}

            if all_pass(verdict):
                out_f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                out_f.flush()
                n_kept += 1
            else:
                rec_out = dict(rec)
                rec_out["_judge_verdict"] = verdict
                rej_f.write(json.dumps(rec_out, ensure_ascii=False) + "\n")
                rej_f.flush()
                n_rej += 1

            if n_in % 20 == 0:
                elapsed = time.time() - started
                print(
                    f"[{n_in}] kept={n_kept} rejected={n_rej} "
                    f"acc_rate={n_kept / n_in:.0%} elapsed={elapsed:.0f}s",
                    file=sys.stderr,
                )

    print(
        f"DONE. in={n_in} kept={n_kept} rejected={n_rej} "
        f"acc_rate={(n_kept / n_in) if n_in else 0:.0%}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
