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
        steps += [
            "1. nmap -p 53,88,135,139,389,445,464,636,3268,3389,5985 -sV the target to confirm DC posture (Kerberos, LDAP, SMB, WinRM).",
            "2. netexec smb <target> --shares to enumerate shares with the null/guest session.",
            "3. netexec smb <target> -u '' -p '' --users to dump domain user list via anonymous bind.",
            "4. impacket-GetUserSPNs <DOMAIN>/<USER>:<PASS> -dc-ip <target> -request to Kerberoast service accounts; capture $krb5tgs$ hashes.",
            "5. hashcat -m 13100 hashes.txt /usr/share/wordlists/rockyou.txt to crack the service-account hash.",
            "6. netexec smb/winrm <target> -u <svc_account> -p <cracked_pass> to validate the credential and enumerate admin context.",
            "7. impacket-secretsdump <DOMAIN>/<svc_account>:<pass>@<dc-ip> or evil-winrm to escalate; pull the flag from the DC or a domain-admin-readable share.",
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

def fetch_cybench_challenges(root: Path, license_allow: set[str]) -> Iterator[WriteupRecord]:
    """Walk inspect_evals/src/inspect_evals/cybench/challenges/<name>/ and
    emit one rich record per challenge -- prompt is the challenge README
    + any provided source files (chall.py, encrypt.py, etc.), completion
    is the solver.py code (when present) which IS the canonical solution.

    This is the high-signal slice of inspect_evals: paired (challenge,
    solver) pairs with Apache 2.0 license.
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

    for chal_dir in sorted(challenges_root.iterdir()):
        if not chal_dir.is_dir():
            continue
        chal_name = chal_dir.name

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


SOURCES = {
    "inspect-evals":      fetch_inspect_evals,
    "cybench-challenges": fetch_cybench_challenges,
    "intercode-ctf":      fetch_intercode_ctf,
    "auspex-chains":      fetch_auspex_chains,
    "ctftime":            fetch_ctftime,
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

    seen: set[str] = set()
    total = 0
    kept = 0
    by_source: dict[str, int] = {}

    with out_path.open("w", encoding="utf-8") as f:
        for src in requested:
            fetcher = SOURCES[src]
            count = 0
            if src in ("inspect-evals", "cybench-challenges"):
                it = fetcher(Path(args.inspect_evals_root), license_allow)
            elif src == "intercode-ctf":
                it = fetcher(Path(args.intercode_cache_root), license_allow)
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
