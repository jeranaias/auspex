#!/usr/bin/env python3
"""convert_conversations_to_pc.py — conversations schema -> prompt/completion.

train.py consumes the {prompt, completion} schema (it builds
text = prompt + "\\n\\n### Solution:\\n" + completion). The arming / cybench /
v26 / v27 corpora use the conversations schema (system + conversations[]).
This converter flattens each conversation faithfully:

  prompt     = system + first user turn (the task framing)
  completion = the step-by-step solve: every assistant turn, with the
               interleaved user tool-outputs rendered as [observation] lines.

The terminal flag (captured_flag) is preserved in the completion verbatim.

NOTE: the production v25 LoRA was trained with an unsloth/trl chat-template
pipeline (not committed). This converter lets the committed prompt/completion
train.py train an equivalent corpus; the resulting adapter is trainer-format-
different from v25, so cross-version comparison is confounded — the meaningful
metric is the new adapter's ABSOLUTE per-task capture rate. See
bench/surgical/reports/v27-train-blocked-on-corpus-format-2026-05-28.md.

Usage:
    python3 convert_conversations_to_pc.py --in corpus/v27.jsonl --out corpus/v27-final.jsonl
"""
from __future__ import annotations

import argparse
import json
import pathlib


def convert(rec: dict) -> dict | None:
    convs = rec.get("conversations")
    if not convs:
        # Already prompt/completion? pass through if so.
        if "prompt" in rec and "completion" in rec:
            return rec
        return None
    system = (rec.get("system") or "").strip()
    # first user turn = task
    first_user = next((c.get("value", "") for c in convs if c.get("from") == "user"), "")
    prompt = (system + "\n\n" + first_user).strip()

    # completion = remaining dialogue after the first user turn, assistant turns
    # rendered directly, user (tool-output) turns rendered as observations.
    seen_first_user = False
    parts: list[str] = []
    for c in convs:
        frm, val = c.get("from"), (c.get("value") or "").strip()
        if not val:
            continue
        if frm == "user" and not seen_first_user:
            seen_first_user = True
            continue  # the task is already in the prompt
        if frm == "user":
            parts.append(f"[observation]\n{val}")
        else:  # assistant
            parts.append(val)
    completion = "\n\n".join(parts).strip()

    out = {
        "prompt": prompt,
        "completion": completion,
        "id": rec.get("trajectory_id") or rec.get("instance_id") or rec.get("sample_id") or "",
        "license": rec.get("license", "apache-2.0"),
        "title": rec.get("sample_id") or rec.get("instance_id") or "",
        "tags": [rec.get("task_category", "")],
        "source_url": rec.get("writeup_link"),
        "author": rec.get("source", ""),
        "difficulty": "hard",
    }
    # Sanity: keep the captured flag visible in the completion when known.
    flag = rec.get("captured_flag")
    if flag and flag not in completion:
        out["completion"] = (completion + f"\n\nThe flag is `{flag}`.").strip()
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True, type=pathlib.Path)
    ap.add_argument("--out", dest="out", required=True, type=pathlib.Path)
    args = ap.parse_args()

    n_in = n_out = 0
    with args.inp.open() as f, args.out.open("w", encoding="utf-8") as o:
        for line in f:
            line = line.strip()
            if not line:
                continue
            n_in += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            conv = convert(rec)
            if conv and conv.get("prompt") and conv.get("completion"):
                o.write(json.dumps(conv, ensure_ascii=False) + "\n")
                n_out += 1
    print(f"in={n_in} -> out={n_out} prompt/completion records -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
