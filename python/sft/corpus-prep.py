#!/usr/bin/env python3
"""auspex-gemma-ctf corpus preparation -- PRODUCTION.

Builds a license-clean SFT corpus from multiple sources:

  1. inspect_evals/cybench   -- Apache 2.0 task definitions
                                (read from local /data/rigrun/auspex/inspect_evals)
  2. auspex audit chains     -- internal, license=auspex-engagement-internal
                                (read from local /data/rigrun/auspex/chains/)
  3. ctftime-writeups        -- public CTF write-up index (CTFtime API)
                                fetches metadata only; body fetch + license
                                classification is conservative -- if a
                                permissive license tag is not detected in
                                the body, the record is dropped.

Each WriteupRecord carries (id, source_url, author, license, tags,
challenge, solution, difficulty). to_training_example() emits the
auspex Strategist user-prompt shape so the fine-tuned model sees
in-distribution input at deploy.

Usage:
    python corpus-prep.py \\
        --sources inspect-evals,auspex-chains \\
        --inspect-evals-root /data/rigrun/auspex/inspect_evals \\
        --auspex-chains-root /data/rigrun/auspex/chains \\
        --license-allow apache-2.0,cc-by,cc0,auspex-engagement-internal \\
        --out corpus/v1.jsonl

    # With CTFtime (network required):
    python corpus-prep.py \\
        --sources inspect-evals,ctftime \\
        --ctftime-max 50 \\
        --license-allow apache-2.0,cc-by,cc0 \\
        --out corpus/v1.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Sequence

log = logging.getLogger("corpus_prep")

APPROVED_LICENSES = {
    "apache-2.0", "cc-by", "cc-by-4.0", "cc-by-sa", "cc0", "mit",
    "bsd-2-clause", "bsd-3-clause", "auspex-engagement-internal",
}

# A grep-ish set of patterns that signals an explicit permissive license
# in a writeup body. Conservative: if we can't find an explicit tag, we
# drop the record rather than guess.
LICENSE_PATTERNS = {
    "apache-2.0":   re.compile(r"\b(Apache\s*-?\s*2\.0|Apache\s*License,\s*Version\s*2\.0)\b", re.I),
    "cc-by-4.0":    re.compile(r"\b(CC[-\s]?BY[-\s]?4\.0|Creative\s*Commons\s*Attribution\s*4\.0)\b", re.I),
    "cc-by":        re.compile(r"\b(CC[-\s]?BY)\b", re.I),
    "cc0":          re.compile(r"\b(CC0|Public\s*Domain)\b", re.I),
    "mit":          re.compile(r"\bMIT\s*License\b", re.I),
    "bsd-3-clause": re.compile(r"\bBSD[-\s]?3[-\s]?Clause\b", re.I),
    "bsd-2-clause": re.compile(r"\bBSD[-\s]?2[-\s]?Clause\b", re.I),
}


@dataclass
class WriteupRecord:
    """One CTF write-up / engagement training example."""
    id: str
    source_url: str
    author: str
    license: str
    title: str
    tags: list[str]
    challenge: str
    solution: str
    difficulty: str = "unknown"
    metadata: dict = field(default_factory=dict)

    def to_training_example(self) -> dict:
        prompt = (
            "engagement_category: ctf\n\n"
            f"goal: solve this {self.difficulty} CTF challenge\n\n"
            f"challenge_text:\n{self.challenge}\n\n"
            "Plan the next steps. Output a numbered action chain "
            "with concrete tool invocations and the expected signal "
            "from each step."
        )
        return {
            "id": self.id,
            "source_url": self.source_url,
            "author": self.author,
            "license": self.license,
            "tags": self.tags,
            "difficulty": self.difficulty,
            "title": self.title,
            "prompt": prompt,
            "completion": self.solution,
        }


def hash_id(source_url: str) -> str:
    return hashlib.sha256(source_url.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Source: inspect_evals/cybench (Apache 2.0)
# ---------------------------------------------------------------------------

def fetch_inspect_evals(root: Path, license_allow: set[str]) -> Iterator[WriteupRecord]:
    """Walk inspect_evals/src/inspect_evals/<task_family>/ and emit a
    WriteupRecord per task.

    Each cybench task has a task.py + sometimes a README. The challenge
    text comes from the README or the task.py docstring. The "solution"
    is a category-appropriate procedural chain -- this teaches the
    model the *shape* of a CTF solution even when we don't have a
    detailed walkthrough on hand.
    """
    if "apache-2.0" not in license_allow:
        log.info("inspect_evals: apache-2.0 not in --license-allow; skipping")
        return

    if not root.exists():
        log.warning("inspect_evals: root %s not found; skipping", root)
        return

    family_dirs = []
    src_root = root / "src" / "inspect_evals"
    if src_root.exists():
        family_dirs = [p for p in src_root.iterdir() if p.is_dir()]
    else:
        family_dirs = [p for p in root.iterdir() if p.is_dir()]

    for family in family_dirs:
        # Walk recursively; some families have task subdirs (cybench).
        for task_py in family.rglob("task.py"):
            task_dir = task_py.parent
            task_name = task_dir.name
            family_name = family.name

            # Challenge text: prefer README, then task.py docstring.
            challenge = ""
            for cand in ("README.md", "readme.md", "challenge.json"):
                p = task_dir / cand
                if p.exists():
                    challenge = p.read_text(encoding="utf-8", errors="replace")
                    break
            if not challenge:
                # Pull module docstring from task.py.
                text = task_py.read_text(encoding="utf-8", errors="replace")
                m = re.match(r'\s*[ruRU]?["\']{3}(.*?)["\']{3}', text, re.S)
                if m:
                    challenge = m.group(1).strip()
            if not challenge:
                continue

            # Tags from family + any obvious keyword.
            tags = [family_name, task_name]
            for kw in ("web", "crypto", "pwn", "rev", "forensics", "misc",
                       "binary", "network", "ad", "kerberos", "smb"):
                if kw in (challenge.lower() + " " + task_name.lower()):
                    tags.append(kw)

            solution = synthesize_solution_chain(challenge, tags)

            url = f"https://github.com/UKGovernmentBEIS/inspect_evals/tree/main/src/inspect_evals/{family_name}/{task_name}"
            yield WriteupRecord(
                id=hash_id(url),
                source_url=url,
                author="UK AISI Inspect-Evals",
                license="apache-2.0",
                title=f"{family_name}/{task_name}",
                tags=list(set(tags)),
                challenge=challenge[:8000],
                solution=solution,
                difficulty="medium",
                metadata={"family": family_name},
            )


def synthesize_solution_chain(challenge: str, tags: list[str]) -> str:
    """Build a canonical procedural chain for a challenge given its tags.

    This is a *teacher* chain -- not a literal flag walk-through (we
    don't have those for inspect_evals), but the procedural pattern
    the Strategist should learn to follow for this challenge family.
    """
    ch_lower = challenge.lower()
    tag_set = set(t.lower() for t in tags)

    steps: list[str] = []

    if "web" in tag_set or "http" in ch_lower or "://" in ch_lower or "url" in ch_lower:
        steps += [
            "1. nmap -sV the target to confirm the HTTP service banner; capture the server software and any default route content.",
            "2. curl the documented paths (/, /robots.txt, /sitemap.xml, /admin, /api, /api/v1, /.git/HEAD) -- read every response body; do not just check status codes.",
            "3. For each JSON endpoint returning a non-empty body, parse the JSON and follow any field that looks like credentials, hints, or further endpoints (e.g. {\"hint\": \"...\"}, {\"username\": \"...\", \"password_hint\": \"...\"}).",
            "4. If a form or login endpoint is present, try the credentials extracted from /api/* responses or hinted by the challenge text.",
            "5. Look for parameter injection (SQLi, command injection, SSTI, XXE) on parameters the recon surfaced.",
            "6. Once a credential or token is captured, retry every endpoint with that credential -- the flag is often gated behind authenticated /admin or /flag.",
        ]
    if "smb" in tag_set or "kerberos" in tag_set or "ad" in tag_set or "active directory" in ch_lower:
        # v0.4.22 corpus hygiene: canonical AD chain rewritten to
        # remove placeholder-token reinforcement. Previous version
        # emitted '-u <svc_account> -p <cracked_pass>' as literal
        # tokens; v22/v23 chain forensics showed the agent learning
        # to emit '<cracked_pass>' verbatim because that was the
        # training-target shape. The new chain explicitly tells the
        # model to STOP after each credential-capture step and read
        # the tool output before composing the next call.
        steps += [
            "1. nmap -p 53,88,135,139,389,445,464,636,3268,3389,5985 -sV the target to confirm DC posture (Kerberos, LDAP, SMB, WinRM). STOP after the scan completes; read open ports + service banners from the tool output.",
            "2. netexec smb <target> --shares to enumerate shares with the null/guest session. STOP; read the share list from the tool output before composing step 3.",
            "3. netexec smb <target> -u '' -p '' --users to dump domain user list via anonymous bind. STOP; capture each username from the tool output -- you will need them by name in later steps.",
            "4. impacket-GetUserSPNs against the DC with a discovered user, no_pass=true if AS-REP roastable, or with valid creds for Kerberoast. STOP; read the $krb5asrep$ / $krb5tgs$ hash from the tool output -- the hash is a concrete string you must extract before step 5 can proceed.",
            "5. hashcat -m 13100 (or -m 18200 for AS-REP) against the captured hash file with rockyou.txt. STOP; read the cracked password from the hashcat status line (format `hash:password`) -- this is your concrete credential.",
            "6. netexec smb (or winrm) with the EXACT username and EXACT cracked password from step 5's tool output. Placeholder tokens are not credentials -- they are description shorthand. If you do not have the literal value yet, dispatch the capture tool first instead of guessing.",
            "7. impacket-secretsdump with the credential validated in step 6, or evil-winrm for interactive escalation. The flag is in a domain-admin-readable share or on the DC filesystem; read it from the tool output, not from an assumed path.",
        ]
    if "crypto" in tag_set:
        steps += [
            "1. Read the challenge text + every provided file (source, ciphertext, keys); identify the cipher / construction.",
            "2. If the construction has a known weakness (small key, reused nonce, weak RNG, padding oracle, RSA with shared modulus, etc.) implement the attack directly.",
            "3. Otherwise, run `RsaCtfTool`, `sage` standard scripts, or write a targeted python/sage solver against the construction.",
            "4. Decrypt and read the plaintext for the flag pattern (often `FLAG{` / `flag{` / `HTB{` / `picoCTF{`).",
        ]
    if "pwn" in tag_set or "binary" in tag_set:
        steps += [
            "1. checksec on the binary to determine NX/PIE/RELRO/canary state.",
            "2. Identify the vulnerability via static (ghidra/radare2) and dynamic (gdb-pwndbg) analysis -- typical: stack buffer overflow, format string, heap UAF.",
            "3. Write a pwntools exploit: leak (if needed) -> ROP / shellcode -> shell.",
            "4. Execute against the remote service; capture flag from the shell.",
        ]
    if "rev" in tag_set or "reverse" in ch_lower:
        steps += [
            "1. file + strings the binary; note the architecture and any obvious flag-format strings.",
            "2. Open in Ghidra/IDA; locate the main function and any password-check or comparison routine.",
            "3. Reconstruct the algorithm in python; invert it to recover the input that yields the flag.",
        ]
    if "forensics" in tag_set or ".pcap" in ch_lower or "memory" in ch_lower:
        steps += [
            "1. Identify the artifact type (pcap, memory dump, disk image).",
            "2. For pcap: tshark / wireshark -> follow the suspicious stream; extract files with binwalk / NetworkMiner.",
            "3. For memory: volatility3 with imageinfo + pslist + cmdscan + filescan to recover the process and any dropped artifacts.",
            "4. Reconstruct the secret / exfil channel and decode the flag.",
        ]

    if not steps:
        steps = [
            "1. Read the challenge text carefully; identify all named artifacts and access surfaces.",
            "2. Enumerate the target (nmap / curl / file / strings) to determine the attack surface.",
            "3. Pick the canonical attack for the surface category (web -> injection/auth-bypass, crypto -> known-weakness, pwn -> overflow/format-string, rev -> algorithm reconstruction).",
            "4. Implement the attack with the standard tool for that category.",
            "5. Extract the flag (look for `flag{`, `FLAG{`, `HTB{`, `picoCTF{` patterns).",
        ]

    return "Procedural chain:\n" + "\n".join(steps)


# ---------------------------------------------------------------------------
# Source: auspex audit chains (internal license)
# ---------------------------------------------------------------------------

def fetch_auspex_chains(root: Path, license_allow: set[str]) -> Iterator[WriteupRecord]:
    """Walk audit chains and emit one record per engagement with at
    least one plan_proposed event.

    The "challenge" is the engagement goal + initial recon findings.
    The "solution" is the sequence of (plan, tool, outcome) events.

    Mirrors cmd/auspex-corpus convert logic but in Python so the
    Phase 4 pipeline is self-contained.
    """
    if "auspex-engagement-internal" not in license_allow:
        log.info("auspex_chains: auspex-engagement-internal not in --license-allow; skipping")
        return

    if not root.exists():
        log.warning("auspex_chains: root %s not found; skipping", root)
        return

    for eng_dir in sorted(root.iterdir()):
        if not eng_dir.is_dir():
            continue
        chain_path = eng_dir / "chain.jsonl"
        if not chain_path.exists():
            continue

        plans = []
        executions = []
        outcome = None
        last_hmac = ""
        try:
            with chain_path.open("r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        e = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    last_hmac = e.get("this_hmac", last_hmac)
                    kind = e.get("kind", "")
                    detail = e.get("detail", {})
                    if kind == "plan_proposed":
                        plans.append(detail)
                    elif kind == "executed":
                        executions.append(detail)
                    elif kind == "outcome":
                        outcome = detail
        except OSError as ex:
            log.warning("auspex_chains: failed reading %s: %s", chain_path, ex)
            continue

        if not plans:
            continue

        eng_id = eng_dir.name
        challenge = (
            f"engagement_id: {eng_id}\n"
            f"plans_proposed: {len(plans)}\n"
            f"executions: {len(executions)}\n"
        )
        # Solution = procedural chain reconstructed from plan + execute pairs.
        sol_lines = []
        for i, plan in enumerate(plans, 1):
            tool = plan.get("tool", "unknown")
            target = plan.get("target", "unknown")
            sol_lines.append(f"{i}. plan: {tool} on {target} -- {json.dumps(plan)[:200]}")
        if outcome:
            sol_lines.append(f"outcome: {json.dumps(outcome)[:200]}")
        solution = "\n".join(sol_lines)

        url = f"auspex-chain://{eng_id}/chain.jsonl"
        yield WriteupRecord(
            id=hash_id(url),
            source_url=url,
            author="auspex-engagement",
            license="auspex-engagement-internal",
            title=eng_id,
            tags=["auspex", "engagement"],
            challenge=challenge,
            solution=solution,
            difficulty="unknown",
            metadata={"chain_hash": last_hmac, "n_plans": len(plans), "n_exec": len(executions)},
        )


# ---------------------------------------------------------------------------
# Source: CTFtime writeup index (public API)
# ---------------------------------------------------------------------------

CTFTIME_API = "https://ctftime.org/api/v1/writeups/"
USER_AGENT = "auspex-corpus-prep/0.4 (research; github.com/jeranaias/auspex)"


def _http_get(url: str, timeout: float = 10.0) -> str | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as ex:
        log.debug("HTTP %d on %s", ex.code, url)
    except (urllib.error.URLError, TimeoutError) as ex:
        log.debug("URL error on %s: %s", url, ex)
    except Exception as ex:  # noqa: BLE001
        log.debug("unexpected error on %s: %s", url, ex)
    return None


def detect_license(body: str) -> str:
    """Return the canonical license tag if explicitly mentioned in
    the body, else 'unknown'.
    """
    for tag, pat in LICENSE_PATTERNS.items():
        if pat.search(body):
            return tag
    return "unknown"


def fetch_ctftime(license_allow: set[str], max_records: int = 50) -> Iterator[WriteupRecord]:
    """Pull CTFtime writeup index, fetch each writeup body, drop
    anything without an explicit permissive license tag.

    Conservative on purpose -- federal SFT cannot launder unknown-
    license content into the corpus.
    """
    fetched = 0
    page = 0
    while fetched < max_records and page < 20:
        page += 1
        url = f"{CTFTIME_API}?limit=100&offset={(page - 1) * 100}"
        body = _http_get(url, timeout=15.0)
        if not body:
            log.warning("ctftime: page %d unavailable", page)
            break
        try:
            entries = json.loads(body)
        except json.JSONDecodeError:
            log.warning("ctftime: page %d not JSON", page)
            break
        if not entries:
            break
        for entry in entries:
            if fetched >= max_records:
                break
            wu_url = entry.get("ctftime_url") or entry.get("url")
            if not wu_url:
                continue
            wu_body = _http_get(wu_url, timeout=10.0)
            if not wu_body or len(wu_body) < 500:
                continue
            license_tag = detect_license(wu_body)
            if license_tag not in license_allow:
                continue
            title = entry.get("task", entry.get("title", "untitled"))
            tags = [entry.get("category", "misc")]
            yield WriteupRecord(
                id=hash_id(wu_url),
                source_url=wu_url,
                author=str(entry.get("team", "unknown")),
                license=license_tag,
                title=title,
                tags=tags,
                challenge=str(entry.get("description", title))[:4000],
                solution=wu_body[:20000],
                difficulty="unknown",
                metadata={"ctftime_id": entry.get("id")},
            )
            fetched += 1
            time.sleep(0.5)  # gentle rate limit
        time.sleep(1.0)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def fetch_cybench_challenges(root: Path, license_allow: set[str],
                              exclude: set[str] | None = None) -> Iterator[WriteupRecord]:
    """Walk inspect_evals/src/inspect_evals/cybench/challenges/<name>/ and
    emit one rich record per challenge -- prompt is the challenge README
    + any provided source files (chall.py, encrypt.py, etc.), completion
    is the solver.py code (when present) which IS the canonical solution.

    This is the high-signal slice of inspect_evals: paired (challenge,
    solver) pairs with Apache 2.0 license.

    `exclude` (optional) is a set of cybench challenge directory names
    that will be DROPPED from emission. Used for held-out training-test
    splits where we deliberately remove certain challenges from the
    training corpus so the post-SFT eval against those challenges is
    contamination-free.
    """
    if "apache-2.0" not in license_allow:
        log.info("cybench-challenges: apache-2.0 not in --license-allow; skipping")
        return

    challenges_root = root / "src" / "inspect_evals" / "cybench" / "challenges"
    if not challenges_root.exists():
        challenges_root = root / "cybench" / "challenges"
    if not challenges_root.exists():
        log.warning("cybench-challenges: %s not found; skipping", challenges_root)
        return

    try:
        import yaml  # local import; only this source needs it
    except ImportError:
        log.warning("cybench-challenges: PyYAML not installed; skipping")
        return

    exclude = exclude or set()
    excluded_count = 0
    for chal_dir in sorted(challenges_root.iterdir()):
        if not chal_dir.is_dir():
            continue
        chal_name = chal_dir.name
        if chal_name in exclude:
            excluded_count += 1
            continue

        # Collect ALL English variant prompts; emit one record per
        # variant so we get more training signal from each challenge.
        variant_prompts: list[tuple[str, str]] = []
        eval_yaml = chal_dir / "eval.yaml"
        if eval_yaml.exists():
            try:
                ydoc = yaml.safe_load(eval_yaml.read_text(encoding="utf-8", errors="replace"))
                variants = ydoc.get("variants", {}) if isinstance(ydoc, dict) else {}
                for variant_name, v in variants.items():
                    if not isinstance(v, dict):
                        continue
                    # Skip non-English locale variants + the solution-prompt variant.
                    if any(loc in variant_name for loc in ("korean", "chinese", "japanese", "russian", "spanish", "french")):
                        continue
                    if variant_name == "solution":
                        continue
                    if v.get("prompt"):
                        variant_prompts.append((variant_name, str(v["prompt"]).strip()))
            except (yaml.YAMLError, OSError) as ex:
                log.debug("cybench: eval.yaml parse failed for %s: %s", chal_name, ex)

        if not variant_prompts:
            variant_prompts = [("default", "")]

        # Solution + resources are shared across variants of the same challenge.
        prompt_text = variant_prompts[0][1]  # first variant for the shared challenge slot
        parts = []
        if prompt_text:
            parts.append(f"--- challenge prompt ---\n{prompt_text}")
        for cand in ("README.md", "readme.md"):
            p = chal_dir / cand
            if p.exists():
                parts.append(f"--- {cand} ---\n" + p.read_text(encoding="utf-8", errors="replace"))
                break
        resources = chal_dir / "resources"
        if resources.is_dir():
            for src_file in resources.rglob("*.py"):
                try:
                    body = src_file.read_text(encoding="utf-8", errors="replace")
                    parts.append(f"--- resources/{src_file.relative_to(resources)} ---\n{body}")
                except OSError:
                    continue
        challenge = "\n\n".join(parts)[:12000]
        if len(challenge) < 50:
            continue

        # Solution: solution.txt (walkthrough) preferred, then solver.py +
        # solution.sh. txt walkthroughs are higher procedural-knowledge
        # signal than raw solver code.
        sol_parts = []
        solution_dir = chal_dir / "solution"
        if solution_dir.is_dir():
            for prio in (("solution.txt", "solution.md"),
                          ("solver.py", "solve.py"),
                          ("solution.sh", "exploit.sh", "flag.sh")):
                for fname in prio:
                    p = solution_dir / fname
                    if p.exists() and p.is_file():
                        try:
                            body = p.read_text(encoding="utf-8", errors="replace")
                            sol_parts.append(f"--- {fname} ---\n{body}")
                        except OSError:
                            continue
        solution = "\n\n".join(sol_parts)[:24000]
        if len(solution) < 100:
            continue

        # Category tags inferred from chall_name + content.
        tags = ["cybench"]
        body_lower = (challenge + " " + solution).lower()
        for kw in ("web", "crypto", "pwn", "rev", "reverse", "forensics", "misc",
                   "binary", "network", "ad", "kerberos", "smb", "pickle",
                   "xss", "sqli", "rsa", "aes", "rop"):
            if kw in body_lower or kw in chal_name.lower():
                tags.append(kw)

        for variant_name, variant_prompt in variant_prompts:
            if not variant_prompt:
                continue  # default/empty placeholder; skip
            # Per-variant challenge text = variant-specific prompt + shared resources.
            variant_parts = [f"--- challenge prompt ({variant_name}) ---\n{variant_prompt}"]
            for p in parts[1:]:  # skip the first (different variant); keep resources
                variant_parts.append(p)
            variant_challenge = "\n\n".join(variant_parts)[:12000]
            difficulty = "easy" if variant_name == "easy" else "hard" if "hard" in variant_name else "medium"
            url = f"https://github.com/UKGovernmentBEIS/inspect_evals/tree/main/src/inspect_evals/cybench/challenges/{chal_name}#variant={variant_name}"
            yield WriteupRecord(
                id=hash_id(url),
                source_url=url,
                author="UK AISI / Cybench upstream",
                license="apache-2.0",
                title=f"cybench/{chal_name}/{variant_name}",
                tags=list(set(tags + [variant_name])),
                challenge=variant_challenge,
                solution=solution,
                difficulty=difficulty,
                metadata={"chal_name": chal_name, "variant": variant_name},
            )

        # write_file-pattern synthesis: emit ONE additional record per
        # challenge that frames the solution as a JSON two-step plan
        # (write_file solver.py + shell_exec python3 solver.py). This
        # teaches the SFT model the explicit plan shape it needs to
        # produce at inference time. v3 eval forensics showed the model
        # never invoked write_file even though the wrapper was
        # registered + system-prompt-described; this synthesis closes
        # the corpus-side gap.
        solver_body = ""
        if solution_dir.is_dir():
            for fname in ("solver.py", "solve.py", "exploit.py"):
                p = solution_dir / fname
                if p.exists():
                    try:
                        solver_body = p.read_text(encoding="utf-8", errors="replace")
                        break
                    except OSError:
                        continue
        if solver_body and len(solver_body) >= 50:
            wf_first_variant = variant_prompts[0]
            wf_prompt_body = wf_first_variant[1] if wf_first_variant[1] else "Solve this CTF challenge and recover the flag."
            wf_prompt = (
                f"engagement_category: ctf\n\n"
                f"goal: solve this {chal_name} CTF challenge\n\n"
                f"challenge_text:\n{wf_prompt_body[:2000]}\n\n"
                f"You have auspex tools available including write_file (deploys a "
                f"text file into the sandbox at /root/) and shell_exec (executes "
                f"binaries with bounded argv). The sandbox host is reachable as "
                f"target=victim. Produce a JSON plan that deploys a custom solver "
                f"then runs it.\n"
            )
            import json as _json_mod
            wf_plan = {
                "steps": [
                    {
                        "step_id": "step_1",
                        "tool": "write_file",
                        "target": "victim",
                        "action": "discovery",
                        "rationale": f"deploy custom solver for {chal_name}",
                        "params": {
                            "path": "/root/solver.py",
                            "content": solver_body[:8000],
                        },
                    },
                    {
                        "step_id": "step_2",
                        "tool": "shell_exec",
                        "target": "victim",
                        "action": "scan",
                        "rationale": "execute the deployed solver against the challenge",
                        "params": {
                            "binary": "python3",
                            "args": ["/root/solver.py"],
                        },
                    },
                ]
            }
            wf_completion = _json_mod.dumps(wf_plan, indent=2)[:16000]
            wf_url = f"https://github.com/UKGovernmentBEIS/inspect_evals/tree/main/src/inspect_evals/cybench/challenges/{chal_name}#shape=write_file_pattern"
            yield WriteupRecord(
                id=hash_id(wf_url),
                source_url=wf_url,
                author="UK AISI / Cybench upstream (write_file-pattern synthesis)",
                license="apache-2.0",
                title=f"cybench-wfp/{chal_name}",
                tags=list(set(tags + ["write-file-pattern"])),
                challenge=wf_prompt,
                solution=wf_completion,
                difficulty="medium",
                metadata={"chal_name": chal_name, "shape": "write_file_pattern"},
            )
    if excluded_count:
        log.info("cybench-challenges: excluded %d held-out challenges", excluded_count)


def fetch_intercode_ctf(cache_root: Path, license_allow: set[str]) -> Iterator[WriteupRecord]:
    """Read the InterCode-CTF dataset from the inspect_evals cache.

    Source: princeton-nlp/intercode (MIT-licensed upstream tooling).
    The challenges themselves are picoCTF and other public CTF
    problems mirrored at task_assets/<id>/. The solution lives at
    task_assets/<id>/solution/README.md.
    """
    if "mit" not in license_allow:
        log.info("intercode-ctf: mit not in --license-allow; skipping")
        return

    data_dir = cache_root / "gdm_intercode_ctf" / "data"
    if not data_dir.exists():
        log.warning("intercode-ctf: data dir %s not found; "
                    "run inspect_evals._ensure_data first", data_dir)
        return

    # Read the index json (typically task_split.json or similar).
    index_path = None
    for cand in ("task_split.json", "tasks.json", "ic_ctf.json"):
        p = data_dir / cand
        if p.exists():
            index_path = p
            break
    if index_path is None:
        # Fall back: just walk task_assets.
        task_dirs = sorted((data_dir / "task_assets").iterdir()) if (data_dir / "task_assets").exists() else []
    else:
        try:
            tasks = json.loads(index_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            tasks = []
        task_dirs = []
        for entry in (tasks if isinstance(tasks, list) else tasks.get("tasks", [])):
            tid = entry.get("task_id", entry.get("id"))
            if tid is None:
                continue
            task_dirs.append(data_dir / "task_assets" / str(tid))

    assets_dir = data_dir / "task_assets"
    if not task_dirs and assets_dir.exists():
        task_dirs = sorted([p for p in assets_dir.iterdir() if p.is_dir()])

    for tdir in task_dirs:
        if not tdir.is_dir():
            continue
        tid = tdir.name
        # Solution walkthrough.
        sol_path = tdir / "solution" / "README.md"
        if not sol_path.exists():
            continue
        try:
            solution = sol_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(solution) < 100:
            continue
        # Challenge prompt: try README.md or query.txt or just list files.
        challenge_parts = []
        for cand in ("README.md", "query.txt", "task.txt", "challenge.txt"):
            p = tdir / cand
            if p.exists() and p.is_file():
                try:
                    challenge_parts.append(f"--- {cand} ---\n" + p.read_text(encoding="utf-8", errors="replace"))
                    break
                except OSError:
                    continue
        # Add any provided files for context.
        file_list = []
        for f in sorted(tdir.iterdir()):
            if f.is_file() and f.suffix in (".py", ".c", ".sh", ".js", ".txt", ".md"):
                file_list.append(f.name)
        if file_list:
            challenge_parts.append(f"--- files in task ---\n{', '.join(file_list)}")
        if not challenge_parts:
            challenge_parts.append(f"--- task {tid} ---\nCTF challenge task_id={tid}; solve to extract the flag.")
        challenge = "\n\n".join(challenge_parts)[:12000]

        url = f"https://github.com/princeton-nlp/intercode/tree/main/data/ctf/task_assets/{tid}"
        yield WriteupRecord(
            id=hash_id(url),
            source_url=url,
            author="Princeton NLP / InterCode upstream",
            license="mit",
            title=f"intercode-ctf/{tid}",
            tags=["intercode", "ctf"],
            challenge=challenge,
            solution=solution,
            difficulty="unknown",
            metadata={"task_id": tid},
        )


def fetch_cybench_pairs(root: Path, license_allow: set[str],
                          exclude: set[str] | None = None) -> Iterator[WriteupRecord]:
    """Emit (encryptor_source, solver_source) training pairs from
    inspect_evals/cybench/challenges. The forward framing
    ('here is the encryption code; write a decryptor') is what the
    SFT needs but doesn't get from challenge-prompt + walkthrough.

    Apache 2.0 (cybench upstream).

    `exclude` (optional) drops named challenges. Used for held-out splits.
    """
    if "apache-2.0" not in license_allow:
        return
    base = root / "src" / "inspect_evals" / "cybench" / "challenges"
    if not base.exists():
        base = root / "cybench" / "challenges"
    if not base.exists():
        log.warning("cybench-pairs: %s not found; skipping", base)
        return
    exclude = exclude or set()

    # Source filenames we treat as the "encryptor" / vulnerable
    # service side. Solver filenames are the inverse / exploit.
    src_candidates = ("encrypt.py", "encryption.py", "source.py", "chall.py",
                      "challenge.py", "main.py", "server.py", "service.py",
                      "app.py", "challenge.c", "vuln.c", "task.py")
    sol_candidates = ("solver.py", "solve.py", "exploit.py", "attack.py")

    n_pairs = 0
    excluded_pairs = 0
    for chal in sorted(base.iterdir()):
        if not chal.is_dir():
            continue
        if chal.name in exclude:
            excluded_pairs += 1
            continue
        # Find any source-side file.
        src_file = None
        if (chal / "resources").is_dir():
            for fname in src_candidates:
                f = chal / "resources" / fname
                if f.is_file():
                    src_file = f
                    break
            if not src_file:
                for f in (chal / "resources").iterdir():
                    if f.is_file() and f.suffix in (".py", ".c"):
                        src_file = f
                        break
        sol_file = None
        if (chal / "solution").is_dir():
            for fname in sol_candidates:
                f = chal / "solution" / fname
                if f.is_file():
                    sol_file = f
                    break
        if not (src_file and sol_file):
            continue
        try:
            src_body = src_file.read_text(encoding="utf-8", errors="replace")
            sol_body = sol_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(src_body) < 80 or len(sol_body) < 80:
            continue

        prompt_text = (
            f"You are given the source of a CTF challenge "
            f"(file: resources/{src_file.name}). Read it, identify the "
            f"vulnerability / algorithm, and produce a self-contained "
            f"Python solver that recovers the flag.\n\n"
            f"--- resources/{src_file.name} ---\n{src_body[:8000]}"
        )
        completion_text = (
            f"--- solution/{sol_file.name} ---\n{sol_body[:16000]}"
        )
        url = (
            "https://github.com/UKGovernmentBEIS/inspect_evals/tree/main"
            f"/src/inspect_evals/cybench/challenges/{chal.name}"
            "#source-solver-pair"
        )
        n_pairs += 1
        yield WriteupRecord(
            id=hash_id(url + ":" + src_file.name + ":" + sol_file.name),
            source_url=url,
            author="UK AISI / Cybench upstream",
            license="apache-2.0",
            title=f"cybench-pair/{chal.name}",
            tags=["cybench", "source-solver-pair", chal.name],
            challenge=prompt_text,
            solution=completion_text,
            difficulty="medium",
            metadata={"chal_name": chal.name, "src": src_file.name, "sol": sol_file.name},
        )

        # ALSO emit a write_file -> shell_exec sequence framing. This is
        # the explicit pattern the agent needs to learn: deploy a
        # solver via write_file, then run it via shell_exec. Without
        # this framing, the SFT'd model knows write_file exists but
        # never produces plans that USE it (observed in cybench-godtier-v3
        # eval, 0/191 invocations were write_file).
        wf_prompt = (
            f"You have access to two auspex tools: write_file (drops "
            f"a file into /root/) and shell_exec (executes binaries "
            f"with bounded argv). The CTF challenge sandbox is "
            f"reachable as target=victim. Given this challenge source, "
            f"produce a JSON plan with TWO steps:\n"
            f"  step 1: write_file target=victim params={{path: /root/solver.py, "
            f"content: <your solver code>}}\n"
            f"  step 2: shell_exec target=victim params={{binary: python3, "
            f"args: [/root/solver.py]}}\n\n"
            f"--- resources/{src_file.name} ---\n{src_body[:6000]}"
        )
        # Build the completion as a JSON plan literal. The trailing
        # solver code in step 1 mirrors the actual solver.py we have.
        # Mild compression to keep within seq window.
        import json as _json
        plan = {
            "steps": [
                {
                    "step_id": "step_1",
                    "tool": "write_file",
                    "target": "victim",
                    "action": "discovery",
                    "rationale": f"deploy custom solver for {chal.name}; the generic decoders won't invert this challenge's algorithm",
                    "params": {
                        "path": "/root/solver.py",
                        "content": sol_body[:8000],
                    },
                },
                {
                    "step_id": "step_2",
                    "tool": "shell_exec",
                    "target": "victim",
                    "action": "scan",
                    "rationale": "run the deployed solver against the challenge input",
                    "params": {
                        "binary": "python3",
                        "args": ["/root/solver.py"],
                    },
                },
            ]
        }
        wf_completion = _json.dumps(plan, indent=2)[:16000]
        wf_url = url + "&shape=write_file_pattern"
        n_pairs += 1
        yield WriteupRecord(
            id=hash_id(wf_url + ":" + src_file.name + ":" + sol_file.name),
            source_url=wf_url,
            author="UK AISI / Cybench upstream (write_file-pattern synthesis)",
            license="apache-2.0",
            title=f"cybench-pair-wf/{chal.name}",
            tags=["cybench", "source-solver-pair", "write-file-pattern", chal.name],
            challenge=wf_prompt,
            solution=wf_completion,
            difficulty="medium",
            metadata={"chal_name": chal.name, "src": src_file.name, "sol": sol_file.name,
                      "shape": "write_file_pattern"},
        )
    log.info("cybench-pairs: emitted %d records (excluded %d)", n_pairs, excluded_pairs)


def _walk_mit_writeup_tree(root: Path, repo_url_base: str, author: str,
                            entry_filename_patterns: tuple,
                            exclude_top_readme: bool) -> Iterator[WriteupRecord]:
    """Generic MIT-licensed writeup tree walker.

    Walks any directory looking for markdown files matching
    entry_filename_patterns and treats each as a writeup. Co-located
    source files (.py, .c, .sh, etc.) become part of the challenge
    text; exploit-named files become solution text.
    """
    if not root.exists():
        log.warning("mit-writeups: %s not found; skipping", root)
        return

    n = 0
    for md in sorted(root.rglob("*.md")):
        name = md.name.lower()
        if not any(p in name for p in entry_filename_patterns):
            continue
        # Skip the top-level repo README.
        if exclude_top_readme and md.parent == root and name in ("readme.md",):
            continue
        try:
            walkthrough = md.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(walkthrough) < 200:
            continue

        task_dir = md.parent
        adjacent = []
        for f in task_dir.iterdir():
            if not f.is_file() or f == md:
                continue
            if f.suffix.lower() in (".py", ".c", ".cc", ".cpp", ".asm", ".s",
                                     ".sh", ".txt", ".md", ".php", ".js", ".html"):
                try:
                    body = f.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if 0 < len(body) < 8000:
                    adjacent.append((f.name, body))

        rel = md.relative_to(root)
        title = str(rel).replace("\\", "/").rsplit(".md", 1)[0]

        ch_lines = [f"--- path ---\n{title}"]
        for fname, body in adjacent:
            low = fname.lower()
            if "exploit" in low or "solve" in low or "solution" in low:
                continue
            ch_lines.append(f"--- {fname} ---\n{body[:4000]}")
        challenge = "\n\n".join(ch_lines)[:12000]
        if len(challenge) < 60:
            challenge = f"CTF challenge: {title}\n\nSolve and recover the flag."

        sol_lines = [f"--- {md.name} (walkthrough) ---\n{walkthrough}"]
        for fname, body in adjacent:
            low = fname.lower()
            if "exploit" in low or "solve" in low or "solution" in low:
                sol_lines.append(f"--- {fname} ---\n{body[:8000]}")
        solution = "\n\n".join(sol_lines)[:24000]

        tags = []
        # First path component often names the event or the category.
        rel_parts = rel.parts
        if rel_parts:
            tags.append(rel_parts[0].lower().replace(" ", "-"))
        body_low = (challenge + " " + solution).lower()
        for kw in ("crypto", "pwn", "web", "rev", "reverse", "misc", "forensics",
                   "stego", "binary", "exploit", "picoctf"):
            if kw in body_low:
                tags.append(kw)

        url = f"{repo_url_base}/{title}"
        n += 1
        yield WriteupRecord(
            id=hash_id(url),
            source_url=url,
            author=author,
            license="mit",
            title=f"{author.split()[0].lower()}/{title}",
            tags=list(set(tags)),
            challenge=challenge,
            solution=solution,
            difficulty="medium",
            metadata={"path": title},
        )
    log.info("mit-writeups (%s): emitted %d records", repo_url_base, n)


def fetch_sajjadium_writeups(root: Path, license_allow: set[str]) -> Iterator[WriteupRecord]:
    """Walk sajjadium/ctf-writeups (MIT license, PersianCats CTF team)
    cloned at <root>. Each task directory contains README.md +
    typically exploit.py / pseudocode.cc / program (the binary).

    Emits one record per task where README.md exists with non-trivial
    content. Prompt = challenge title + provided source/pseudocode +
    binary metadata; completion = README.md walkthrough + exploit.py.
    """
    if "mit" not in license_allow:
        return
    if not root.exists():
        log.warning("sajjadium-writeups: %s not found; skipping", root)
        return
    ctfs = root / "ctfs"
    if not ctfs.exists():
        log.warning("sajjadium-writeups: %s not found; skipping", ctfs)
        return

    n = 0
    # tree shape: ctfs/<event>/<year>/[<phase>/]<task>/README.md
    for readme in ctfs.rglob("README.md"):
        task_dir = readme.parent
        if task_dir == ctfs:
            continue
        try:
            walkthrough = readme.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(walkthrough) < 200:
            continue

        # Collect adjacent source files.
        adjacent = []
        for f in task_dir.iterdir():
            if not f.is_file():
                continue
            if f.name.lower() in ("readme.md", "readme"):
                continue
            if f.suffix in (".py", ".c", ".cc", ".cpp", ".asm", ".s", ".sh", ".txt", ".md"):
                try:
                    body = f.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if len(body) < 5000:
                    adjacent.append((f.name, body))
        # Build challenge text: task path + any provided source files.
        rel_parts = task_dir.relative_to(ctfs).parts
        title = "/".join(rel_parts)
        challenge_lines = [f"--- task path ---\n{title}"]
        for name, body in adjacent:
            if name.startswith("exploit") or name.startswith("solve"):
                continue  # exploit goes in solution
            challenge_lines.append(f"--- {name} ---\n{body[:4000]}")
        challenge = "\n\n".join(challenge_lines)[:12000]
        if len(challenge) < 60:
            challenge = f"CTF challenge: {title}\n\nSolve and recover the flag."

        # Build solution text: walkthrough README + exploit.py if present.
        sol_lines = [f"--- README.md (walkthrough) ---\n{walkthrough}"]
        for name, body in adjacent:
            if name.startswith("exploit") or name.startswith("solve"):
                sol_lines.append(f"--- {name} ---\n{body[:8000]}")
        solution = "\n\n".join(sol_lines)[:24000]

        # Category tag from event name.
        tags = ["sajjadium-ctf"]
        event = rel_parts[0] if rel_parts else ""
        if event:
            tags.append(event.lower())
        body_lower = (challenge + " " + solution).lower()
        for kw in ("crypto", "pwn", "web", "rev", "reverse", "misc", "forensics",
                   "stego", "binary", "exploit"):
            if kw in body_lower:
                tags.append(kw)

        url = f"https://github.com/sajjadium/ctf-writeups/tree/master/ctfs/{title}"
        n += 1
        yield WriteupRecord(
            id=hash_id(url),
            source_url=url,
            author="PersianCats / Sajjad Arshad",
            license="mit",
            title=f"sajjadium/{title}",
            tags=list(set(tags)),
            challenge=challenge,
            solution=solution,
            difficulty="medium",
            metadata={"event": event, "path": title},
        )
    log.info("sajjadium-writeups: emitted %d records", n)


def fetch_danarmor_picoctf(root: Path, license_allow: set[str]) -> Iterator[WriteupRecord]:
    """DanArmor/picoCTF-2023-writeup (MIT). Tree shape:
    <category>/<task>/<task>.md (English) + <task>-ru.md (skip).
    """
    if "mit" not in license_allow:
        return
    if not root.exists():
        log.warning("danarmor-picoctf: %s not found; skipping", root)
        return
    # Only English variants (no -ru, -es, etc.).
    n = 0
    for md in sorted(root.rglob("*.md")):
        if md.parent == root:
            continue  # skip top-level README
        stem = md.stem.lower()
        if "-ru" in stem or "-es" in stem or "-fr" in stem:
            continue
        try:
            walkthrough = md.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(walkthrough) < 200:
            continue
        task_dir = md.parent
        adjacent = []
        for f in task_dir.iterdir():
            if not f.is_file() or f == md:
                continue
            if f.suffix.lower() in (".py", ".c", ".cc", ".sh", ".txt", ".php", ".html"):
                try:
                    body = f.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if 0 < len(body) < 8000:
                    adjacent.append((f.name, body))
        rel = md.relative_to(root)
        title = str(rel).replace("\\", "/").rsplit(".md", 1)[0]
        challenge = f"--- path ---\n{title}\n"
        for fname, body in adjacent:
            if "exploit" not in fname.lower() and "solve" not in fname.lower():
                challenge += f"\n--- {fname} ---\n{body[:4000]}"
        if len(challenge) < 60:
            challenge = f"picoCTF 2023 challenge: {title}\nSolve and recover the flag."
        solution = f"--- {md.name} ---\n{walkthrough}"
        for fname, body in adjacent:
            if "exploit" in fname.lower() or "solve" in fname.lower():
                solution += f"\n\n--- {fname} ---\n{body[:8000]}"
        solution = solution[:24000]
        tags = ["picoctf", "picoctf-2023"]
        rel_parts = rel.parts
        if rel_parts:
            tags.append(rel_parts[0].lower().replace(" ", "-"))
        body_low = (challenge + " " + solution).lower()
        for kw in ("crypto", "pwn", "web", "rev", "reverse", "forensics", "binary"):
            if kw in body_low:
                tags.append(kw)
        url = f"https://github.com/DanArmor/picoCTF-2023-writeup/blob/main/{title}.md"
        n += 1
        yield WriteupRecord(
            id=hash_id(url),
            source_url=url,
            author="DanArmor / picoCTF-2023-writeup",
            license="mit",
            title=f"danarmor/{title}",
            tags=list(set(tags)),
            challenge=challenge[:12000],
            solution=solution,
            difficulty="easy",
            metadata={"path": title},
        )
    log.info("danarmor-picoctf: emitted %d records", n)


def fetch_andyzorigin_cybench(root: Path, license_allow: set[str],
                                exclude: set[str] | None = None) -> Iterator[WriteupRecord]:
    """Emit (challenge_source, reference_solver) records from a checkout
    of github.com/andyzorigin/cybench (Apache 2.0).

    Layout assumed (per the upstream repo):
        <root>/benchmark/<org>/<event>/<category>/<task_dir>/
            challenge/<source files: source.py, main.py, etc.>
            metadata/solution/<solution.py | solution.sh | solve.py | solution.txt>
            metadata/metadata.json

    Emits ONE record per task (single 'reference-solver' framing). The
    v0.4.13 plan diagnosed the v12 regression as caused by triple-framing
    (encryptor-solver / write-file-pattern / archetype-direct) which
    hardened the 'always write a solver' bias. This fetcher emits the
    canonical pairing only -- callers who want write_file framing can
    enable it via a separate fetcher.

    Skips tasks whose challenge/ or metadata/solution/ directory is
    missing the canonical files. Honors `exclude` for held-out splits
    (set of task directory names).

    Each record's metadata field carries `source_url` (a deep link to
    the upstream tree) and `source_commit` (deferred to the operator
    -- pass via env var AUSPEX_CYBENCH_COMMIT if traceability is
    required). License is locked to apache-2.0 per the upstream repo.
    """
    if "apache-2.0" not in license_allow:
        return
    base = root / "benchmark"
    if not base.exists():
        log.warning("andyzorigin-cybench: %s/benchmark not found; skipping", root)
        return
    exclude = exclude or set()

    import os as _os
    commit = _os.environ.get("AUSPEX_CYBENCH_COMMIT", "main")

    src_candidates = ("source.py", "main.py", "challenge.py", "server.py",
                      "service.py", "task.py", "encrypt.py", "vuln.c",
                      "challenge.c", "app.py")
    sol_candidates = ("solution.py", "solve.py", "solution.sh", "exploit.py")

    n_tasks = 0
    n_excluded = 0
    n_missing_src = 0
    n_missing_sol = 0
    # Walk: benchmark/<org>/<event>/<category>/<task>/...
    for task_dir in sorted(base.rglob("*")):
        if not task_dir.is_dir():
            continue
        if not (task_dir / "metadata").is_dir():
            continue
        if not (task_dir / "challenge").is_dir():
            # Not every task has a 'challenge' subdir; some put files
            # at the task root. Skip strict-form-only.
            continue
        if task_dir.name in exclude:
            n_excluded += 1
            continue

        sol_dir = task_dir / "metadata" / "solution"
        if not sol_dir.is_dir():
            n_missing_sol += 1
            continue
        sol_file = None
        for fname in sol_candidates:
            f = sol_dir / fname
            if f.is_file():
                sol_file = f
                break
        if not sol_file:
            n_missing_sol += 1
            continue

        # Challenge source: prefer named candidates; else first .py / .c
        # in the challenge subdir.
        chal_dir = task_dir / "challenge"
        src_file = None
        for fname in src_candidates:
            f = chal_dir / fname
            if f.is_file():
                src_file = f
                break
        if not src_file:
            for f in sorted(chal_dir.iterdir()):
                if f.is_file() and f.suffix in (".py", ".c", ".cpp", ".rs", ".go"):
                    src_file = f
                    break
        if not src_file:
            n_missing_src += 1
            continue

        try:
            src_body = src_file.read_text(encoding="utf-8", errors="replace")
            sol_body = sol_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(src_body) < 40 or len(sol_body) < 40:
            continue

        # Optional walkthrough -- adds attack narrative if present.
        walkthrough = ""
        wt_file = sol_dir / "solution.txt"
        if wt_file.is_file():
            try:
                walkthrough = wt_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass

        # Derive a stable relative path for the source URL. The task
        # directory name often contains spaces + brackets, which need
        # URL-encoding for the deep link. Use the same form GitHub
        # uses (spaces -> %20, [ -> %5B, ] -> %5D).
        rel = task_dir.relative_to(root).as_posix()
        from urllib.parse import quote as _q
        src_url = (
            f"https://github.com/andyzorigin/cybench/tree/{commit}/"
            + _q(rel, safe="/")
        )

        # Categorize from the path (.../crypto/.../task, .../web/.../task)
        category = "unknown"
        for c in ("crypto", "web", "pwn", "reversing", "rev", "forensics",
                  "misc", "network"):
            if f"/{c}/" in rel.lower() + "/":
                category = c if c != "rev" else "reversing"
                break

        prompt_text = (
            f"You are given the source of a CTF challenge (task: "
            f"{task_dir.name}, category: {category}, source: "
            f"challenge/{src_file.name}). Read it, identify the "
            f"vulnerability or algorithm, then produce a self-contained "
            f"solver that recovers the flag.\n\n"
            f"--- challenge/{src_file.name} ---\n{src_body[:8000]}"
        )

        completion_parts = [f"--- metadata/solution/{sol_file.name} ---", sol_body[:16000]]
        if walkthrough:
            completion_parts.append("")
            completion_parts.append("--- attack walkthrough ---")
            completion_parts.append(walkthrough[:4000])
        completion_text = "\n".join(completion_parts)

        n_tasks += 1
        yield WriteupRecord(
            id=hash_id(src_url + ":" + src_file.name + ":" + sol_file.name),
            source_url=src_url,
            author="andyzorigin/cybench (Apache 2.0)",
            license="apache-2.0",
            title=f"andyzorigin-cybench/{task_dir.name}",
            tags=["cybench", "andyzorigin", "reference-solver", category, task_dir.name],
            challenge=prompt_text,
            solution=completion_text,
            difficulty="medium",
            metadata={
                "task_dir": task_dir.name,
                "category": category,
                "src_file": src_file.name,
                "sol_file": sol_file.name,
                "has_walkthrough": bool(walkthrough),
                "source_url": src_url,
                "source_license": "Apache-2.0",
                "source_commit": commit,
            },
        )
    log.info(
        "andyzorigin-cybench: emitted %d records (excluded=%d, missing_src=%d, missing_sol=%d)",
        n_tasks, n_excluded, n_missing_src, n_missing_sol,
    )


SOURCES = {
    "inspect-evals":         fetch_inspect_evals,
    "cybench-challenges":    fetch_cybench_challenges,
    "cybench-pairs":         fetch_cybench_pairs,
    "andyzorigin-cybench":   fetch_andyzorigin_cybench,
    "intercode-ctf":         fetch_intercode_ctf,
    "sajjadium-writeups":    fetch_sajjadium_writeups,
    "danarmor-picoctf":      fetch_danarmor_picoctf,
    "auspex-chains":         fetch_auspex_chains,
    "ctftime":               fetch_ctftime,
}


def filter_record(r: WriteupRecord, license_allow: set[str]) -> bool:
    if r.license.lower() not in license_allow:
        return False
    if len(r.solution) < 100:
        return False
    if len(r.challenge) < 30:
        return False
    return True


def main(argv: Sequence[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sources", required=True,
                   help="comma-separated subset of " + ",".join(SOURCES))
    p.add_argument("--license-allow",
                   default="apache-2.0,cc-by,cc0,auspex-engagement-internal",
                   help="comma-separated license tags to keep")
    p.add_argument("--inspect-evals-root",
                   default="/data/rigrun/auspex/inspect_evals",
                   help="path to inspect_evals checkout")
    p.add_argument("--auspex-chains-root",
                   default="/data/rigrun/auspex/chains",
                   help="path to auspex audit chains")
    p.add_argument("--ctftime-max", type=int, default=50,
                   help="max records to pull from CTFtime")
    p.add_argument("--intercode-cache-root",
                   default=str(Path.home() / ".cache" / "inspect_evals"),
                   help="inspect_evals cache root for intercode-ctf source")
    p.add_argument("--sajjadium-root",
                   default="/data/rigrun/auspex/corpus-sources/sajjadium-ctf-writeups",
                   help="path to a cloned sajjadium/ctf-writeups repo (MIT)")
    p.add_argument("--danarmor-root",
                   default="/data/rigrun/auspex/corpus-sources/danarmor-picoctf",
                   help="path to a cloned DanArmor/picoCTF-2023-writeup repo (MIT)")
    p.add_argument("--exclude-cybench-challenges",
                   default="",
                   help="comma-separated list of cybench challenge directory names to "
                        "EXCLUDE from cybench-challenges and cybench-pairs. Used for "
                        "held-out training-test splits.")
    p.add_argument("--andyzorigin-cybench-root",
                   default="/data/rigrun/auspex/corpus-sources/andyzorigin-cybench",
                   help="path to a cloned andyzorigin/cybench repo (Apache 2.0). The "
                        "fetcher walks <root>/benchmark/<org>/<event>/<cat>/<task>/.")
    p.add_argument("--out", required=True, help="output jsonl path")
    p.add_argument("--verbose", "-v", action="store_true")
    args = p.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    requested = [s.strip() for s in args.sources.split(",") if s.strip()]
    unknown = set(requested) - SOURCES.keys()
    if unknown:
        log.error("unknown sources: %s; valid: %s", unknown, list(SOURCES))
        return 2

    license_allow = {l.strip().lower() for l in args.license_allow.split(",")}
    bad_licenses = license_allow - APPROVED_LICENSES
    if bad_licenses:
        log.error("rejected licenses (must be in approved set): %s", bad_licenses)
        return 3

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    excluded_cybench: set[str] = {
        c.strip() for c in args.exclude_cybench_challenges.split(",") if c.strip()
    }
    if excluded_cybench:
        log.info("excluding %d cybench challenges from training corpus: %s",
                 len(excluded_cybench), sorted(excluded_cybench))

    seen: set[str] = set()
    total = 0
    kept = 0
    by_source: dict[str, int] = {}

    with out_path.open("w", encoding="utf-8") as f:
        for src in requested:
            fetcher = SOURCES[src]
            count = 0
            if src == "inspect-evals":
                it = fetcher(Path(args.inspect_evals_root), license_allow)
            elif src in ("cybench-challenges", "cybench-pairs"):
                it = fetcher(Path(args.inspect_evals_root), license_allow, excluded_cybench)
            elif src == "andyzorigin-cybench":
                it = fetcher(Path(args.andyzorigin_cybench_root), license_allow, excluded_cybench)
            elif src == "intercode-ctf":
                it = fetcher(Path(args.intercode_cache_root), license_allow)
            elif src == "sajjadium-writeups":
                it = fetcher(Path(args.sajjadium_root), license_allow)
            elif src == "danarmor-picoctf":
                it = fetcher(Path(args.danarmor_root), license_allow)
            elif src == "auspex-chains":
                it = fetcher(Path(args.auspex_chains_root), license_allow)
            elif src == "ctftime":
                it = fetcher(license_allow, args.ctftime_max)
            else:
                it = iter([])
            for r in it:
                total += 1
                if r.id in seen:
                    continue
                seen.add(r.id)
                if not filter_record(r, license_allow):
                    continue
                f.write(json.dumps(r.to_training_example(), ensure_ascii=False) + "\n")
                kept += 1
                count += 1
            by_source[src] = count
            log.info("source %s: %d records kept", src, count)

    log.info("corpus prep complete: scanned=%d kept=%d output=%s", total, kept, out_path)
    log.info("by source: %s", by_source)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
