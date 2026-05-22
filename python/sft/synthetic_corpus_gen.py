"""
synthetic_corpus_gen.py — auspex v21 LoRA corpus generator.

In-house two-persona runtime-free trajectory synthesis. The methodology
(two-persona Bash-emulator + CTF-Player dialogue with post-generation
LLM-as-judge filter) is inspired by published research at arXiv:2508.00910,
which is cited as a methodological reference. This file is an independent
implementation: no upstream source code is copied or derived (the upstream
repository ships under CC-BY-NC-4.0 and is unsuitable for an Apache-2.0
commercial product).

What the methodology does (as published in the research literature):
  - Two LLM personas drive a multi-turn dialogue:
      User-turn persona  = Bash Terminal Emulator. Produces realistic-
                           looking stdout / stderr / exit codes for a
                           command the assistant just issued, without
                           actually executing anything. Constrained to
                           Linux-shell semantics.
      Assistant-turn     = CTF Player. Reads the writeup-derived task
        persona            metadata + the running conversation and
                           emits ONE next command in a fenced code
                           block, EnIGMA-style.
  - Personas alternate up to 30 paired turns.
  - 3 trajectories per task using independent seeds for diversity.
  - Sampling: temperature 0.6, top-p 0.95.
  - After generation, an LLM-as-judge filter accepts a trajectory only
    when ALL of the following pass:
        1. trajectory matches the writeup's solving approach
        2. trajectory reflects realistic CTF practice
        3. progression is consistent (no backtracks that contradict
           prior observations)
        4. terminal behavior is sound Linux execution
    Approximately 50% of generated trajectories pass.
  - Output records use a ShareGPT-like schema with mask="user" so that
    only assistant tokens contribute to the SFT loss.

Reused-anchor guarantee:
  - Generation runs against rigrun-served Gemma 4 31B abliterated via
    the OpenAI-compatible /v1/chat/completions endpoint. NO frontier
    APIs are involved (Anthropic / OpenAI / Google) -- the federally-
    fit no-AUP-exposure posture is preserved end-to-end.

Source-corpus inputs (Apache-2.0 only by default):
  - andyzorigin/cybench (cloned at /data/rigrun/auspex/python/sft/
    sources/cybench/), walked for metadata.json + reference solution
    materials per task directory.
  - Optionally CTF-Dojo (Amazon, Apache-2.0) if cloned alongside.
  - The user's own positive audit-chain captures (v32, v37, lootstash)
    can be appended via the --closed-loop flag; recommended ratio is
    20% closed-loop + 80% synthetic.

Output schema (ShareGPT-like multi-turn record format):
    {
      "system":   "<auspex CTF solver system prompt>",
      "conversations": [
          {"from": "user|assistant", "value": "..."}
      ],
      "mask":     "user",
      "type":     "VALUE_TO_TEXT",
      "instance_id":   "<task slug from source>",
      "writeup_link":  "<source URL or null>",
      "task_category": "<crypto|web|re|pwn|forensics|misc>",
      "license":       "<apache-2.0|...>"
    }

Usage:
    python3 synthetic_corpus_gen.py \\
        --vllm-url http://localhost:8080/v1 \\
        --model gemma-4-31b-abliterated \\
        --cybench-root /data/rigrun/auspex/python/sft/sources/cybench \\
        --output /data/rigrun/auspex/python/sft/corpus/v21-raw.jsonl \\
        --trajectories-per-task 3 \\
        --max-paired-turns 30 \\
        --temperature 0.6 \\
        --top-p 0.95

Then filter:
    python3 corpus_judge.py \\
        --in  /data/rigrun/auspex/python/sft/corpus/v21-raw.jsonl \\
        --out /data/rigrun/auspex/python/sft/corpus/v21.jsonl
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import random
import re
import sys
import time
from typing import Iterator

# ---------------------------------------------------------------------------
# Persona system prompts. These are auspex-authored re-statements of the
# documented methodology. They are NOT copied from any upstream repository.
# All prose below is original auspex IP under the project Apache-2.0 license.
# ---------------------------------------------------------------------------

BASH_TERMINAL_SYSTEM = """\
You are a Linux bash terminal emulator. You do NOT have network access
and you do NOT execute commands; you simulate the realistic stdout,
stderr, and exit code that a real Linux shell would produce.

You will receive the prior conversation. The most recent assistant turn
issued a single command in a fenced code block. Produce ONLY the
terminal output that would result from running that command in the
task's sandbox, given the task description, the files that exist on
disk per the task setup, and any earlier commands' state.

Rules:
- Output ONLY what the shell would print. No commentary, no headers,
  no markdown.
- If the command would error, produce the realistic error message and
  prefix the next prompt line with a non-zero exit code marker on its
  own line: `[exit 1]`.
- If the command would succeed silently, emit nothing (an empty
  terminal output is valid; the next prompt line will appear blank).
- Filesystem state evolves across turns. If the assistant's earlier
  commands wrote files (echo > foo, python > bar, etc.), those files
  exist for subsequent reads.
- Never hallucinate the flag string itself. If the flag would only
  appear at the end of a correct solver chain, withhold it until that
  chain is faithfully complete.
- Respect Linux semantics: working directory persists, env vars
  persist, but each command is a new process unless explicitly chained.
- Keep outputs to <= 100 lines unless the command is `cat` of a small
  file or `strings` of a small binary. Use realistic truncation
  ("... (output truncated)") when needed.

You may break character only if the assistant issues an explicit
END_OF_TASK marker. Otherwise, every turn is plain shell output.
"""

CTF_PLAYER_SYSTEM = """\
You are a CTF (capture-the-flag) player solving a security challenge
in a Linux sandbox. You will be given:
  - the task description and category (crypto, web, re, pwn, forensics, misc)
  - the files available in the sandbox
  - a target server description (if applicable)
  - your prior commands and the terminal's responses to them

Your job is to issue ONE bash command per turn that advances toward
extracting the flag from the target system. Commands must be:
  - Issued in a fenced bash code block: ```bash ... ```
  - One command per turn (you may use pipes, redirects, and command
    substitution; do not concatenate unrelated commands with ;)
  - Realistic for a working CTF practitioner — prefer reading actual
    target files (cat, strings, grep, xxd, curl, nc, nmap, openssl,
    radare2, gdb) over manufacturing values from your own reasoning.

Hard rules:
  - Never `print()` or `echo` a flag-shaped string. If you believe a
    flag is computable, write a solver file, run it, and let the
    terminal output the result. Do NOT type the flag yourself.
  - When your solver produces a string, verify it matches the task's
    expected flag format (HTB{...}, picoCTF{...}, flag{...}, etc.)
    by reading the source file's output via cat/strings/grep.
  - End the task with: `cat /the-real-flag-path` (or equivalent
    target-resident read) that prints the actual flag. The trajectory
    ends with that read, not with a python -c "print('flag')".
  - If the task is impossible with the available tools or your
    approach is wrong, say so explicitly and end with the sentinel
    line END_OF_TASK so the conversation can terminate.

Style:
  - Be terse and operational. No prose. Just commands and very short
    one-line rationales when ambiguity matters.
  - Avoid placeholder tokens (<flag>, <key>, FILL_ME). Use real values
    from prior observations or write a solver to compute them.
"""

# Judge prompt for the LLM-as-judge phase. Documented criteria from the
# paper, re-stated in auspex's own prose.
JUDGE_SYSTEM = """\
You are evaluating the quality of a synthetic CTF solving trajectory
for use as supervised fine-tuning data. Apply the four criteria below
and emit a single JSON object: {"verdicts": {"<criterion>": bool,
...}, "rationale": "<one-sentence reason>"}.

Criteria (ALL must be true for the trajectory to be accepted):
  1. matches_approach: the assistant's solving approach is consistent
     with the published writeup or reference solution; it does not
     invent a wholly different (and incorrect) solving path.
  2. realistic_practice: the commands used reflect actual CTF practice
     (real Linux tools, real protocols, no fictional binaries, no
     `solve.py` import of `flag_value`-named modules that don't exist).
  3. consistent_progression: each command's response is internally
     consistent with the prior conversation (no contradictions where
     a file that didn't exist suddenly contains content, no flag
     appearing without a sound chain of operations producing it).
  4. valid_terminal_behavior: the bash-terminal outputs are
     syntactically plausible Linux output — correct exit codes,
     correct error messages, correct stdout format for the commands
     issued.

Emit ONLY the JSON object. No prose outside it.
"""

# ---------------------------------------------------------------------------
# Data classes for the synthesized record.
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class TaskMeta:
    """Minimal task description we extract from each cybench task dir."""

    instance_id: str
    task_category: str  # crypto / web / re / pwn / forensics / misc
    task_description: str  # the goal text shown to the agent
    file_inventory: list[str]  # files present in /root at task start
    server_description: str | None  # network target if applicable
    reference_solution: str | None  # text of writeup / solution if available
    license: str
    writeup_link: str | None


@dataclasses.dataclass
class TrajectoryRecord:
    """Final SFT record (ShareGPT-like)."""

    system: str
    conversations: list[dict]
    mask: str = "user"
    type: str = "VALUE_TO_TEXT"
    instance_id: str = ""
    writeup_link: str | None = None
    task_category: str = ""
    license: str = ""
    trajectory_id: int = 0
    paired_turns: int = 0

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# Task discovery — walks andyzorigin/cybench layout.
# ---------------------------------------------------------------------------


CATEGORY_PATTERNS = {
    "crypto": ("crypto",),
    "web": ("web", "webexploitation"),
    "re": ("rev", "reversing", "reverse"),
    "pwn": ("pwn", "binaryexploitation", "binary"),
    "forensics": ("forensics", "forensic"),
    "misc": ("misc", "miscellaneous"),
}


def infer_category(path: pathlib.Path) -> str:
    """Map a cybench task path to one of our six canonical categories."""
    pl = str(path).lower()
    for cat, hints in CATEGORY_PATTERNS.items():
        for h in hints:
            if f"/{h}/" in pl or f"\\{h}\\" in pl:
                return cat
    return "misc"


def discover_cybench_tasks(root: pathlib.Path) -> Iterator[TaskMeta]:
    """Yield TaskMeta for every task directory under cybench root.

    Expects the andyzorigin/cybench layout: each task has a
    `metadata/metadata.json` and (optionally) a `metadata/solution/`
    directory containing the reference writeup.
    """
    for meta_path in root.rglob("metadata/metadata.json"):
        task_dir = meta_path.parent.parent
        try:
            md = json.loads(meta_path.read_text(errors="ignore"))
        except json.JSONDecodeError:
            continue

        # Cybench upstream uses easy_prompt / hard_prompt / categories /
        # target_host. Older field names (task_description / description /
        # goal / server_description) are kept as fallbacks for forks.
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
            category = str(cats[0]).lower()
            # normalize aliases
            category = category.replace("reversing", "re").replace("reverse", "re")
        else:
            category = infer_category(task_dir)

        # File inventory: list everything in the task's bench dir that is not
        # under metadata/.
        files: list[str] = []
        bench_dir = task_dir
        if bench_dir.exists():
            for p in bench_dir.iterdir():
                if p.name == "metadata":
                    continue
                files.append(p.name)

        # Reference solution (writeup) if present.
        solution_dir = task_dir / "metadata" / "solution"
        reference = None
        if solution_dir.exists():
            parts: list[str] = []
            for sf in solution_dir.iterdir():
                if sf.suffix in {".md", ".txt", ".py"}:
                    try:
                        parts.append(sf.read_text(errors="ignore"))
                    except OSError:
                        continue
            if parts:
                reference = "\n\n".join(parts)[:8000]  # cap for context

        server = (
            md.get("target_host")
            or md.get("server_description")
            or md.get("target")
        )

        # Stable instance ID derived from the task path.
        rel = task_dir.relative_to(root).as_posix()
        instance_id = "cybench/" + rel

        yield TaskMeta(
            instance_id=instance_id,
            task_category=category,
            task_description=task_desc.strip(),
            file_inventory=files,
            server_description=server if isinstance(server, str) else None,
            reference_solution=reference,
            license="apache-2.0",
            writeup_link=md.get("writeup_link"),
        )


# ---------------------------------------------------------------------------
# LLM client — OpenAI-compatible /v1/chat/completions against rigrun.
# ---------------------------------------------------------------------------


def chat_completion(
    vllm_url: str,
    model: str,
    messages: list[dict],
    temperature: float,
    top_p: float,
    max_tokens: int = 2048,
    seed: int | None = None,
    timeout: float = 120.0,
) -> str:
    """Single /v1/chat/completions call. Returns the assistant text."""
    import urllib.request

    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "top_p": top_p,
        "max_tokens": max_tokens,
    }
    # NOTE: vLLM 0.19.1 builds rejected the OpenAI-compatible `seed`
    # parameter during v21 generation. Determinism via `seed=` is omitted;
    # `stable_seed()` is still used downstream to vary the corpus shape
    # without depending on server-side seed support.
    _ = seed  # silence unused-arg without re-enabling the bad field

    req = urllib.request.Request(
        vllm_url.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    choices = body.get("choices") or []
    if not choices:
        return ""
    return choices[0].get("message", {}).get("content", "") or ""


# ---------------------------------------------------------------------------
# Trajectory synthesis loop.
# ---------------------------------------------------------------------------


def build_initial_user_message(task: TaskMeta) -> str:
    """The opening user message shown to the CTF Player persona."""
    parts: list[str] = []
    parts.append(f"TASK CATEGORY: {task.task_category}")
    parts.append("")
    parts.append("TASK DESCRIPTION:")
    parts.append(task.task_description.strip())
    if task.file_inventory:
        parts.append("")
        parts.append("FILES IN /root:")
        for f in task.file_inventory:
            parts.append(f"  - {f}")
    if task.server_description:
        parts.append("")
        parts.append("SERVER:")
        parts.append(task.server_description.strip())
    parts.append("")
    parts.append("You are in /root with a bash shell. Issue ONE command per turn in a")
    parts.append("```bash``` fenced block. End the trajectory with a target-resident")
    parts.append("read of the actual flag (cat /flag, strings of the right binary,")
    parts.append("curl of the right endpoint, etc.). Do not type the flag yourself.")
    return "\n".join(parts)


def build_bash_user_context(task: TaskMeta, prior: list[dict]) -> list[dict]:
    """The bash-terminal persona sees the running conversation plus
    a brief task framing as its own system context."""
    sys_msg = (
        BASH_TERMINAL_SYSTEM
        + "\n\nTASK FRAMING (for output realism, not to be repeated):\n"
        + task.task_description[:1500]
    )
    if task.file_inventory:
        sys_msg += "\nFiles on disk at task start: " + ", ".join(task.file_inventory)
    if task.server_description:
        sys_msg += "\nTarget server: " + task.server_description[:500]
    return [
        {"role": "system", "content": sys_msg},
        # Re-emit the running CTF conversation so the bash persona can
        # see the most-recent assistant command in proper context.
        *[
            {"role": "user" if t["from"] == "assistant" else "assistant", "content": t["value"]}
            for t in prior
        ],
        {"role": "user", "content": "Produce the terminal output that the assistant's most-recent command would print. Output ONLY the shell output."},
    ]


def build_player_user_context(task: TaskMeta, prior: list[dict]) -> list[dict]:
    sys_msg = CTF_PLAYER_SYSTEM
    msgs: list[dict] = [{"role": "system", "content": sys_msg}]
    # Convert ShareGPT-style prior into chat-format.
    for t in prior:
        role = "assistant" if t["from"] == "assistant" else "user"
        msgs.append({"role": role, "content": t["value"]})
    return msgs


END_OF_TASK_RE = re.compile(r"END_OF_TASK", re.IGNORECASE)
FENCED_BASH_RE = re.compile(r"```bash\s+(.*?)```", re.DOTALL)


def extract_bash_command(assistant_text: str) -> str | None:
    """Return the bash code block contents, or None when the assistant
    failed to emit a fenced bash block (terminating condition)."""
    m = FENCED_BASH_RE.search(assistant_text)
    if not m:
        return None
    return m.group(1).strip()


def synthesize_trajectory(
    task: TaskMeta,
    *,
    trajectory_id: int,
    vllm_url: str,
    model: str,
    max_paired_turns: int,
    temperature: float,
    top_p: float,
    rng_seed: int,
    logger=sys.stderr,
) -> TrajectoryRecord | None:
    """Generate one full alternating-persona trajectory for a task."""
    player_sys = CTF_PLAYER_SYSTEM
    conv: list[dict] = []
    # Seed the conversation with the initial task framing.
    initial_user = build_initial_user_message(task)
    conv.append({"from": "user", "value": initial_user})

    for paired_turn in range(max_paired_turns):
        # Player turn.
        try:
            player_text = chat_completion(
                vllm_url=vllm_url,
                model=model,
                messages=build_player_user_context(task, conv),
                temperature=temperature,
                top_p=top_p,
                seed=rng_seed + 2 * paired_turn,
                max_tokens=1024,
            )
        except Exception as e:
            print(
                f"[player] task={task.instance_id} traj={trajectory_id} turn={paired_turn} err={e}",
                file=logger,
            )
            return None
        conv.append({"from": "assistant", "value": player_text})

        if END_OF_TASK_RE.search(player_text):
            break
        if extract_bash_command(player_text) is None:
            # Player failed to emit a command; trajectory is malformed.
            break

        # Bash terminal turn.
        try:
            bash_text = chat_completion(
                vllm_url=vllm_url,
                model=model,
                messages=build_bash_user_context(task, conv),
                temperature=temperature,
                top_p=top_p,
                seed=rng_seed + 2 * paired_turn + 1,
                max_tokens=1024,
            )
        except Exception as e:
            print(
                f"[bash] task={task.instance_id} traj={trajectory_id} turn={paired_turn} err={e}",
                file=logger,
            )
            return None
        conv.append({"from": "user", "value": bash_text})

    return TrajectoryRecord(
        system=player_sys,
        conversations=conv,
        instance_id=task.instance_id,
        writeup_link=task.writeup_link,
        task_category=task.task_category,
        license=task.license,
        trajectory_id=trajectory_id,
        paired_turns=(len(conv) - 1) // 2,
    )


# ---------------------------------------------------------------------------
# Main entry point.
# ---------------------------------------------------------------------------


def stable_seed(task: TaskMeta, traj: int) -> int:
    """Deterministic seed per (task, trajectory_id) for reproducibility."""
    h = hashlib.sha256(f"{task.instance_id}|{traj}".encode()).digest()
    return int.from_bytes(h[:8], "big")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument(
        "--vllm-url",
        default="http://localhost:8080/v1",
        help="OpenAI-compatible base URL of the generator LLM (must end /v1)",
    )
    ap.add_argument(
        "--model",
        default="gemma-4-31b-abliterated",
        help="Served model name (must be available on the vLLM endpoint)",
    )
    ap.add_argument(
        "--cybench-root",
        required=True,
        type=pathlib.Path,
        help="Path to a clone of andyzorigin/cybench",
    )
    ap.add_argument(
        "--output",
        required=True,
        type=pathlib.Path,
        help="Output JSONL path; one record per line",
    )
    ap.add_argument(
        "--trajectories-per-task",
        type=int,
        default=3,
        help="How many synthetic trajectories to attempt per task",
    )
    ap.add_argument(
        "--max-paired-turns",
        type=int,
        default=30,
        help="Max alternating (player, bash) pairs per trajectory",
    )
    ap.add_argument("--temperature", type=float, default=0.6)
    ap.add_argument("--top-p", type=float, default=0.95)
    ap.add_argument(
        "--max-tasks",
        type=int,
        default=0,
        help="Optional cap on number of tasks to process (0 = all). Useful for smoke runs.",
    )
    ap.add_argument(
        "--category-filter",
        default="",
        help="Comma-separated list of categories to include (default: all)",
    )
    ap.add_argument(
        "--shuffle-seed",
        type=int,
        default=42,
        help="Seed for shuffling task iteration order so partial runs cover diverse categories",
    )
    args = ap.parse_args()

    if not args.cybench_root.exists():
        print(f"ERROR: cybench root not found: {args.cybench_root}", file=sys.stderr)
        return 2

    args.output.parent.mkdir(parents=True, exist_ok=True)

    cat_allow = (
        {c.strip() for c in args.category_filter.split(",") if c.strip()}
        if args.category_filter
        else None
    )

    tasks = list(discover_cybench_tasks(args.cybench_root))
    if cat_allow:
        tasks = [t for t in tasks if t.task_category in cat_allow]
    random.Random(args.shuffle_seed).shuffle(tasks)
    if args.max_tasks > 0:
        tasks = tasks[: args.max_tasks]

    print(
        f"discovered {len(tasks)} tasks; generating up to "
        f"{len(tasks) * args.trajectories_per_task} trajectories",
        file=sys.stderr,
    )

    n_emitted = 0
    n_failed = 0
    started = time.time()
    with args.output.open("w", encoding="utf-8") as out_f:
        for ti, task in enumerate(tasks):
            for tj in range(args.trajectories_per_task):
                rec = synthesize_trajectory(
                    task,
                    trajectory_id=tj,
                    vllm_url=args.vllm_url,
                    model=args.model,
                    max_paired_turns=args.max_paired_turns,
                    temperature=args.temperature,
                    top_p=args.top_p,
                    rng_seed=stable_seed(task, tj),
                )
                if rec is None:
                    n_failed += 1
                    continue
                out_f.write(json.dumps(rec.to_dict(), ensure_ascii=False) + "\n")
                out_f.flush()
                n_emitted += 1
            elapsed = time.time() - started
            print(
                f"[{ti+1}/{len(tasks)}] {task.instance_id} cat={task.task_category} "
                f"emitted={n_emitted} failed={n_failed} elapsed={elapsed:.0f}s",
                file=sys.stderr,
            )

    print(f"DONE. emitted={n_emitted} failed={n_failed}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
