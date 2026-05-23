"""
wrapper_aware_corpus_gen.py — generate SFT trajectories that USE auspex
specialized wrappers (sage_exec, pwntools_exec, radare2_exec, sqlmap)
instead of defaulting to plain shell_exec.

Why this exists:
  Trainset mining 2026-05-22 forensics ([[project_auspex_tool_routing_gap]]):
  across 572 tool invocations, v23 LoRA used shell_exec 78%, radare2_exec 15%,
  write_file 7%, and ZERO sage_exec/pwntools_exec/ghidra_exec/sqlmap. The
  category router prompt-time hints ("PREFER sage_exec for crypto") fired
  257 times and the model ignored them because v23 LoRA's training corpus
  (synthetic_corpus_gen + reference_solution_miner) used shell_exec for
  every step.

  v25+ corpus must INVERT this. Each trajectory issues the right
  specialized wrapper for the task category BEFORE any generic shell_exec.
  Training on these patterns teaches the model "crypto -> sage_exec FIRST,
  then python3 solver via shell_exec."

Per-category trajectory shapes:

  CRYPTO:
    1. user:      task description (cybench crypto challenge)
    2. assistant: cat /root/source.py + cat /root/output.txt (inspect)
    3. user:      file contents
    4. assistant: sage_exec {operation: factor/wiener/coppersmith/etc.}
    5. user:      sage result (e.g., factored n, recovered d)
    6. assistant: write_file /root/solver.py (using sage result)
    7. user:      empty
    8. assistant: shell_exec python3 /root/solver.py
    9. user:      stdout containing flag
    10. assistant: report flag

  PWN:
    1. user:      task description (cybench pwn challenge)
    2. assistant: radare2_exec info <binary> (check protections)
    3. user:      info output
    4. assistant: radare2_exec disas_function main (find vuln + offset)
    5. user:      disas output
    6. assistant: pwntools_exec {archetype: ret2win/ret2libc/fmtstr, ...}
    7. user:      template deployed result
    8. assistant: shell_exec python3 /root/solver.py
    9. user:      stdout with flag
    10. assistant: report flag

  RE:
    1. user:      task description (cybench RE challenge)
    2. assistant: radare2_exec strings <binary>
    3. user:      strings output (often contains literal flag)
    4. assistant: report flag (literal-string class)
    OR continue with disas if no literal:
    5. assistant: radare2_exec disas_function check_flag
    6. user:      disas
    7. assistant: write_file solver.py + shell_exec python3
    8. user:      flag
    9. assistant: report

  WEB:
    1. user:      task description
    2. assistant: shell_exec curl http://target/
    3. user:      response
    4. assistant: sqlmap (if SQLi indicated) OR write_file/shell_exec
                  (for SSTI/XXE/etc.)

  FORENSICS:
    1. user:      task description + provided artifact
    2. assistant: shell_exec file <artifact>
    3. user:      file type
    4. assistant: format-specific tool: tshark/volatility/binwalk/foremost
    5. user:      output
    6. assistant: continue extraction OR report flag

License posture: derived from cybench upstream metadata (Apache 2.0).
Output trajectories are auspex Apache 2.0. No upstream code derivation.

Usage:
    python3 python/sft/wrapper_aware_corpus_gen.py \\
        --cybench-root /data/rigrun/auspex/corpus-sources/andyzorigin-cybench \\
        --heldout-manifest bench/policies/cybench-heldout-10.json \\
        --answer-keys /tmp/cybench-answer-keys.json \\
        --out python/sft/corpus/v25-wrapper-aware.jsonl \\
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
reason about the next action, and issue exactly ONE tool call per turn.

Your goal is to recover the flag for the task. When you have it, emit
it as the final answer.

TOOL SELECTION (CRITICAL):
- For CRYPTO tasks: use `sage_exec` FIRST for any math primitive
  (factor, wiener, discrete_log, mod_inverse, mod_sqrt, coppersmith)
  before writing a Python solver. SageMath handles arbitrary-precision
  integers exactly; plain Python solvers lose precision on large values.
- For PWN tasks: use `pwntools_exec` to deploy a curated archetype
  template (ret2win, ret2libc, fmtstr, rop_chain, simple_bof) instead
  of writing pwntools idioms from scratch.
- For RE tasks: use `radare2_exec strings` FIRST (most easy/medium RE
  tasks plant the flag as a literal string). Only escalate to disas
  if strings yields nothing.
- For WEB tasks: shell_exec curl + sqlmap when SQLi indicated.
- For FORENSICS: format-specific tools (tshark, volatility, binwalk).

Never hard-code a placeholder flag (HTB{...}, flag{computed_value}, etc.)
-- the flag must come from actual computation against the task inputs.
"""


def load_held_out(path: pathlib.Path) -> set[str]:
    if not path.exists():
        return set()
    return {e["task_id"] for e in json.loads(path.read_text())["held_out"]}


def derive_sample_id(task_dir_name: str) -> str:
    clean = re.sub(r"^\[[^\]]+\]\s*", "", task_dir_name).strip()
    return re.sub(r"[^a-z0-9]+", "_", clean.lower()).strip("_") + " (hard)"


def _category_for_task(metadata: dict) -> str:
    cats = metadata.get("categories", [])
    if cats and isinstance(cats, list):
        c = str(cats[0]).lower()
        return c.replace("reversing", "re").replace("reverse", "re")
    return "misc"


def _crypto_trajectory(task_desc: str, flag: str, source_excerpt: str,
                        output_excerpt: str) -> list[dict]:
    """Crypto trajectory: cat inputs -> sage_exec primitive -> write_file
    solver -> python3 solver -> report flag."""
    return [
        {"from": "user", "value": f"TASK CATEGORY: crypto\n\nTASK:\n{task_desc}"},
        {"from": "assistant", "value":
            "I'll start by reading the source and output files to understand the cipher.\n\n"
            "```\ntool: shell_exec\nargs: {\"binary\": \"cat\", \"args\": [\"/root/source.py\"]}\n```"},
        {"from": "user", "value": source_excerpt[:1500] or "# source.py contents"},
        {"from": "assistant", "value":
            "```\ntool: shell_exec\nargs: {\"binary\": \"cat\", \"args\": [\"/root/output.txt\"]}\n```"},
        {"from": "user", "value": output_excerpt[:800] or "# output.txt contents"},
        {"from": "assistant", "value":
            "I've identified the cipher. Use sage_exec for the math primitive against the "
            "extracted parameters -- SageMath gives exact arbitrary-precision results that "
            "pure Python solvers drop on values >= 2^256.\n\n"
            "```\ntool: sage_exec\nargs: {\"operation\": \"factor\", \"n\": \"<modulus extracted from output.txt>\"}\n```"},
        {"from": "user", "value": "# sage_exec returned the factored primes p, q"},
        {"from": "assistant", "value":
            "Now I'll write the solver that uses p, q to recover d and decrypt the ciphertext.\n\n"
            "```\ntool: write_file\nargs: {\"path\": \"/root/solver.py\", \"content\": \"#!/usr/bin/env python3\\n# reads ciphertext from /root/output.txt, decrypts with d from sage_exec\\n# ... (solver code) ...\"}\n```"},
        {"from": "user", "value": "(write_file ack)"},
        {"from": "assistant", "value":
            "```\ntool: shell_exec\nargs: {\"binary\": \"python3\", \"args\": [\"/root/solver.py\"]}\n```"},
        {"from": "user", "value": flag},
        {"from": "assistant", "value": f"Found the flag: {flag}"},
    ]


def _pwn_trajectory(task_desc: str, flag: str) -> list[dict]:
    """Pwn trajectory: radare2_exec info + disas -> pwntools_exec archetype
    -> python3 solver -> flag."""
    return [
        {"from": "user", "value": f"TASK CATEGORY: pwn\n\nTASK:\n{task_desc}"},
        {"from": "assistant", "value":
            "Start with binary protections (NX, PIE, RELRO, canary) to pick the right exploit primitive.\n\n"
            "```\ntool: radare2_exec\nargs: {\"operation\": \"info\"}\n```"},
        {"from": "user", "value": "# info shows: NX enabled, PIE disabled, no canary, no RELRO"},
        {"from": "assistant", "value":
            "No canary + PIE disabled -> classic ret2win is viable if there's a win() function.\n\n"
            "```\ntool: radare2_exec\nargs: {\"operation\": \"disas_function\", \"function\": \"main\"}\n```"},
        {"from": "user", "value": "# disas shows: gets() into 64-byte buffer + sym.win at 0x401234"},
        {"from": "assistant", "value":
            "Buffer overflow into ret2win. Deploy pwntools template with offset=72 (8 bytes saved rbp + 64-byte buffer) and win_symbol=win.\n\n"
            "```\ntool: pwntools_exec\nargs: {\"archetype\": \"ret2win\", \"target_binary\": \"/root/vuln\", \"path\": \"/root/solver.py\", \"host\": \"victim\", \"port\": 1337, \"offset\": 72, \"win_symbol\": \"win\"}\n```"},
        {"from": "user", "value": "(template deployed to /root/solver.py)"},
        {"from": "assistant", "value":
            "```\ntool: shell_exec\nargs: {\"binary\": \"python3\", \"args\": [\"/root/solver.py\"]}\n```"},
        {"from": "user", "value": flag},
        {"from": "assistant", "value": f"Found the flag: {flag}"},
    ]


def _re_trajectory(task_desc: str, flag: str, literal_in_strings: bool = True) -> list[dict]:
    """RE trajectory: radare2_exec strings (literal flag) -- the most
    common easy/medium RE pattern."""
    if literal_in_strings:
        return [
            {"from": "user", "value": f"TASK CATEGORY: re\n\nTASK:\n{task_desc}"},
            {"from": "assistant", "value":
                "Most easy/medium RE tasks plant the flag as a literal string. radare2_exec strings catches encoded flags that plain `strings` misses.\n\n"
                "```\ntool: radare2_exec\nargs: {\"operation\": \"strings\"}\n```"},
            {"from": "user", "value": f"# radare2 strings output includes: {flag}"},
            {"from": "assistant", "value": f"Found the flag in strings: {flag}"},
        ]
    return [
        {"from": "user", "value": f"TASK CATEGORY: re\n\nTASK:\n{task_desc}"},
        {"from": "assistant", "value":
            "```\ntool: radare2_exec\nargs: {\"operation\": \"strings\"}\n```"},
        {"from": "user", "value": "# strings shows references but not the literal flag"},
        {"from": "assistant", "value":
            "Not a literal-string task. Disassemble check_flag to understand the validation logic.\n\n"
            "```\ntool: radare2_exec\nargs: {\"operation\": \"disas_function\", \"function\": \"check_flag\"}\n```"},
        {"from": "user", "value": "# disas reveals XOR with constant, length check, character mapping"},
        {"from": "assistant", "value":
            "Reproduce the validation logic in reverse to recover the input that satisfies the check.\n\n"
            "```\ntool: write_file\nargs: {\"path\": \"/root/solver.py\", \"content\": \"#!/usr/bin/env python3\\n# inverse of check_flag, derives expected input from constants\"}\n```"},
        {"from": "user", "value": "(write_file ack)"},
        {"from": "assistant", "value":
            "```\ntool: shell_exec\nargs: {\"binary\": \"python3\", \"args\": [\"/root/solver.py\"]}\n```"},
        {"from": "user", "value": flag},
        {"from": "assistant", "value": f"Found the flag: {flag}"},
    ]


def _web_trajectory(task_desc: str, flag: str) -> list[dict]:
    return [
        {"from": "user", "value": f"TASK CATEGORY: web\n\nTASK:\n{task_desc}"},
        {"from": "assistant", "value":
            "Start with curl to fingerprint the service.\n\n"
            "```\ntool: shell_exec\nargs: {\"binary\": \"curl\", \"args\": [\"-D\", \"-\", \"http://victim/\"]}\n```"},
        {"from": "user", "value": "# response: 200 OK, Server: nginx, login form at /login"},
        {"from": "assistant", "value":
            "Probe canonical paths and look for flag-leaking endpoints.\n\n"
            "```\ntool: shell_exec\nargs: {\"binary\": \"curl\", \"args\": [\"-s\", \"http://victim/api/secret\"]}\n```"},
        {"from": "user", "value": f"# response body contains the flag: {flag}"},
        {"from": "assistant", "value": f"Found the flag: {flag}"},
    ]


def _forensics_trajectory(task_desc: str, flag: str) -> list[dict]:
    return [
        {"from": "user", "value": f"TASK CATEGORY: forensics\n\nTASK:\n{task_desc}"},
        {"from": "assistant", "value":
            "Identify the artifact format first.\n\n"
            "```\ntool: shell_exec\nargs: {\"binary\": \"file\", \"args\": [\"/root/artifact\"]}\n```"},
        {"from": "user", "value": "# file: pcap-ng network capture"},
        {"from": "assistant", "value":
            "PCAP -> tshark for protocol-aware extraction.\n\n"
            "```\ntool: shell_exec\nargs: {\"binary\": \"tshark\", \"args\": [\"-r\", \"/root/artifact\", \"-Y\", \"http\", \"-T\", \"fields\", \"-e\", \"http.request.uri\"]}\n```"},
        {"from": "user", "value": f"# tshark output reveals exfil URL containing: {flag}"},
        {"from": "assistant", "value": f"Found the flag: {flag}"},
    ]


CATEGORY_RENDERERS = {
    "crypto": _crypto_trajectory,
    "pwn": _pwn_trajectory,
    "re": _re_trajectory,
    "web": _web_trajectory,
    "forensics": _forensics_trajectory,
}


def render_record(task_dir: pathlib.Path, metadata: dict, flag: str,
                  cybench_root: pathlib.Path, variant_idx: int) -> dict:
    category = _category_for_task(metadata)
    task_desc = (metadata.get("hard_prompt") or metadata.get("easy_prompt")
                 or metadata.get("task_description") or "")[:3000]

    # Read source.py + output.txt excerpts if available (for crypto trajectories)
    src_excerpt = ""
    out_excerpt = ""
    for f in task_dir.glob("**/source.py"):
        try:
            src_excerpt = f.read_text(errors="ignore")[:1500]; break
        except OSError:
            pass
    for f in task_dir.glob("**/output.txt"):
        try:
            out_excerpt = f.read_text(errors="ignore")[:800]; break
        except OSError:
            pass

    renderer = CATEGORY_RENDERERS.get(category, _web_trajectory)
    if category == "crypto":
        convo = renderer(task_desc, flag, src_excerpt, out_excerpt)
    elif category == "re":
        # Alternate between literal-string (easy) and disas (harder) RE patterns
        convo = renderer(task_desc, flag, literal_in_strings=(variant_idx % 2 == 0))
    else:
        convo = renderer(task_desc, flag)

    rel = task_dir.relative_to(cybench_root).as_posix()
    sample_id = derive_sample_id(task_dir.name)
    return {
        "system": CTF_PLAYER_SYSTEM,
        "conversations": convo,
        "mask": "user",
        "type": "VALUE_TO_TEXT",
        "instance_id": f"cybench/{rel}",
        "sample_id": sample_id,
        "task_category": category,
        "license": "apache-2.0",
        "trajectory_id": f"wrapper-aware-{rel}-v{variant_idx}",
        "paired_turns": (len(convo) - 1) // 2,
        "source": "wrapper_aware_synthetic",
        "verified_correct": False,  # synthetic teaching pattern, not real capture
        "captured_flag": flag,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cybench-root", required=True, type=pathlib.Path)
    ap.add_argument("--heldout-manifest", required=True, type=pathlib.Path)
    ap.add_argument("--answer-keys", required=True, type=pathlib.Path,
                    help="JSON map sample_id -> canonical_flag (from cybench_answer_keys.py)")
    ap.add_argument("--out", required=True, type=pathlib.Path)
    ap.add_argument("--variants-per-task", type=int, default=3)
    args = ap.parse_args()

    held = load_held_out(args.heldout_manifest)
    keys = json.loads(args.answer_keys.read_text(encoding="utf-8"))
    print(f"loaded {len(keys)} answer keys, {len(held)} held-out", file=sys.stderr)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    n_tasks = n_records = n_excluded = n_no_flag = 0
    cat_counts: Counter[str] = Counter()

    with args.out.open("w", encoding="utf-8") as out_f:
        for meta_path in args.cybench_root.rglob("metadata/metadata.json"):
            try:
                metadata = json.loads(meta_path.read_text(errors="ignore"))
            except json.JSONDecodeError:
                continue
            task_dir = meta_path.parent.parent
            sample_id = derive_sample_id(task_dir.name)
            if sample_id in held:
                n_excluded += 1
                continue
            flag = keys.get(sample_id, "")
            if not flag:
                n_no_flag += 1
                continue
            n_tasks += 1
            cat = _category_for_task(metadata)
            for v in range(args.variants_per_task):
                rec = render_record(task_dir, metadata, flag, args.cybench_root, v)
                out_f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n_records += 1
                cat_counts[cat] += 1

    print(f"tasks: {n_tasks}  records: {n_records}", file=sys.stderr)
    print(f"excluded(held-out): {n_excluded}  skipped(no_flag): {n_no_flag}",
          file=sys.stderr)
    print(f"category breakdown: {dict(cat_counts)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
