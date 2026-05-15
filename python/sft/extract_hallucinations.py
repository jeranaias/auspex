#!/usr/bin/env python3
"""extract_hallucinations.py -- closed-loop SFT negative-class miner.

Companion to extract_capture.py. Where extract_capture.py mines
SUCCESSFUL flag-capture chains for positive-class training records,
this script mines audit chains for the v22-v23 hallucinated-
placeholder class -- plan_proposed events where the strategist
emitted a placeholder token ('cracked_pass', '<password>',
'<hash>', '<svc_account>', ...) as a tool param value instead of
waiting for the previous tool's output to provide the concrete
value.

Each detected case becomes a NEGATIVE training record whose
completion teaches the model to STOP and dispatch the capture tool
first, rather than emit a placeholder. Combined with the existing
positive-class records from extract_capture.py, the closed-loop
posture is:

    positive: "auspex captured a flag; here's the chain that worked"
    negative: "auspex hallucinated a placeholder; here's what should
              have happened instead"

The detection is conservative -- only the exact placeholder
patterns observed in v22-v23 chain forensics fire. False-positive
mining would poison the SFT corpus, so we keep the pattern list
small and explicit.

Usage:
    python3 extract_hallucinations.py CHAIN_JSONL_PATH \\
        --engagement ENG_ID --output corpus_neg.jsonl

Output corpus shape matches extract_capture.py exactly so train.py
can consume both in one pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

# Placeholder patterns observed in v22-v23 chain forensics. Each
# pattern matches a CONCRETE token the strategist emitted as a tool
# param value when it should have used the captured value from a
# prior tool's output.
#
# Conservative principle: prefer false negatives (missed hallucinations
# that don't get into the negative corpus) over false positives
# (legitimate values that get mis-labeled as hallucinations). The
# patterns below are anchored to exact strings or angle-bracketed
# placeholder syntax.
PLACEHOLDER_PATTERNS = [
    re.compile(r"\bcracked_pass(?:word)?\b", re.IGNORECASE),
    re.compile(r"<\s*password\s*>", re.IGNORECASE),
    re.compile(r"<\s*pass\s*>", re.IGNORECASE),
    re.compile(r"<\s*hash\s*>", re.IGNORECASE),
    re.compile(r"<\s*svc_account\s*>", re.IGNORECASE),
    re.compile(r"<\s*username\s*>", re.IGNORECASE),
    re.compile(r"<\s*your_\w+\s*>", re.IGNORECASE),
    re.compile(r"<\s*captured_\w+\s*>", re.IGNORECASE),
    re.compile(r"\bplaceholder\b", re.IGNORECASE),
    re.compile(r"<\s*TBD\s*>", re.IGNORECASE),
    re.compile(r"<\s*FILL[_ ]?IN\s*>", re.IGNORECASE),
]


def iter_chain(path: Path):
    """Yield dict for each line in chain.jsonl. Malformed lines are
    logged and skipped."""
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"warn: skipping malformed line: {exc}", file=sys.stderr)


def find_placeholder(value) -> str:
    """If `value` (or any string inside if it's dict/list) matches a
    placeholder pattern, return the matched placeholder text. Else
    return ''.

    Recurses into dicts and lists so an args dict like
    {'binary': 'netexec', 'args': ['smb', '-u', 'svc_sql', '-p',
    '<cracked_pass>']} is detected.
    """
    if isinstance(value, str):
        for pat in PLACEHOLDER_PATTERNS:
            m = pat.search(value)
            if m:
                return m.group(0)
        return ""
    if isinstance(value, dict):
        for v in value.values():
            hit = find_placeholder(v)
            if hit:
                return hit
        return ""
    if isinstance(value, list):
        for v in value:
            hit = find_placeholder(v)
            if hit:
                return hit
        return ""
    return ""


def collect_hallucinations(records):
    """Walk chain records in order, return list of dicts:
        {invocation_id, tool, target, placeholder, args, prior_findings}

    where prior_findings is the list of (kind, asset, title) findings
    that appeared BEFORE the hallucinating invocation. The corrected
    completion can reference these by index.
    """
    prior_findings: list[dict] = []
    hallucinations: list[dict] = []
    for r in records:
        kind = r.get("kind") or ""
        d = r.get("detail") or {}
        if kind == "finding_registered":
            prior_findings.append({
                "kind": d.get("kind"),
                "asset": d.get("asset"),
                "title": d.get("title"),
            })
            continue
        if kind != "tool_invocation":
            continue
        args = (d.get("args") or {})
        hit = find_placeholder(args)
        if not hit:
            continue
        hallucinations.append({
            "invocation_id": str(d.get("invocation_id") or ""),
            "tool": d.get("tool"),
            "target": d.get("target"),
            "args": args,
            "placeholder": hit,
            "prior_findings": list(prior_findings),
        })
    return hallucinations


def render_correction(h: dict) -> str:
    """Render a corrected completion: STOP-and-capture instructions
    naming the placeholder token + pointing the model at the prior
    findings or a capture tool to dispatch first."""
    tool = h["tool"]
    placeholder = h["placeholder"]
    # Find the most relevant prior finding to anchor on, by kind.
    cred_finding = None
    hash_finding = None
    for f in h["prior_findings"]:
        if f.get("kind") in ("valid_credential", "cracked_password"):
            cred_finding = f
        elif f.get("kind") in (
            "captured_hash", "kerberoast_hash", "asrep_hash", "ntlm_hash"
        ):
            hash_finding = f
    lines = [
        "# STOP-AND-CAPTURE CORRECTION",
        "# Original step (rejected): "
        + json.dumps({"tool": tool, "args": h.get("args")}),
        f"# Placeholder detected: {placeholder!r}",
        "",
        "Do NOT emit placeholder tokens as tool params. Placeholders",
        "are description shorthand, not credentials. If you do not",
        "have the literal value, dispatch the capture tool first.",
        "",
    ]
    if cred_finding:
        lines.append(
            "Prior finding available: valid_credential for "
            f"{cred_finding.get('asset')!r}. Read the EXACT password "
            "from that finding's detail (cracked_password / "
            "stdout_preview field) and use that literal string.")
    elif hash_finding:
        lines.append(
            "Prior finding available: captured hash on "
            f"{hash_finding.get('asset')!r}. Run hashcat (mode 13100 "
            "for TGS-REP, 18200 for AS-REP) against the hash file to "
            "produce the concrete cracked password BEFORE the next "
            "credentialed call.")
    else:
        lines.append(
            "No prior credential or hash finding is available. "
            "Dispatch the capture step first (impacket-GetUserSPNs "
            "for Kerberoast, impacket-GetNPUsers for AS-REP roast, "
            "secretsdump after admin access). Only after the capture "
            "tool's output contains the literal hash/password may you "
            "compose the next credentialed call.")
    lines.append("")
    lines.append("After capture, retry the step with the EXACT value, "
                 "not the placeholder.")
    return "\n".join(lines)


def chain_hash(steps: list[str]) -> str:
    h = hashlib.sha256()
    for s in steps:
        h.update(s.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()[:16]


def build_record(engagement_id: str, h: dict) -> dict:
    """Render one negative-class corpus record from a detected
    hallucination."""
    prior_str = "\n".join(
        f"  - {f.get('kind')}: {f.get('asset')} ({f.get('title')})"
        for f in h["prior_findings"]
    ) or "  (no findings captured yet)"
    prompt = (
        "engagement_category: ad\n\n"
        f"goal: continue the engagement (eng={engagement_id})\n\n"
        "prior_findings:\n" + prior_str + "\n\n"
        "next_step_under_consideration:\n"
        f"  tool: {h['tool']}\n"
        f"  target: {h.get('target')}\n"
        f"  args: {json.dumps(h.get('args'))[:500]}\n\n"
        "Critique this proposed step. If it emits a placeholder "
        "token where a captured value is required, output the "
        "STOP-AND-CAPTURE correction; otherwise return APPROVE."
    )
    completion = render_correction(h)
    rid = chain_hash([prompt, completion])
    return {
        "id": rid,
        "source_url": f"audit-chain://{engagement_id}#inv={h['invocation_id']}",
        "author": "auspex closed-loop hallucination critic",
        "license": "auspex-engagement-internal",
        "tags": [
            "closed-loop",
            "negative-class",
            "hallucinated-placeholder",
            f"placeholder/{h['placeholder'].strip('<>').lower()}",
        ],
        "difficulty": "negative",
        "title": f"hallucination/{engagement_id}: {h['placeholder']}",
        "prompt": prompt,
        "completion": completion,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("chain", type=Path, help="path to chain.jsonl")
    ap.add_argument("--engagement", default="", help="engagement id")
    ap.add_argument("--output", type=Path, required=True,
                    help="append-mode output corpus jsonl")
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

    hallucinations = collect_hallucinations(records)
    if not hallucinations:
        print(f"INFO: no hallucinations in {args.chain}", file=sys.stderr)
        return 0

    seen = set()
    if args.output.exists():
        for line in args.output.open("r", encoding="utf-8"):
            try:
                d = json.loads(line)
                seen.add(d.get("id", ""))
            except json.JSONDecodeError:
                continue

    new_records = []
    for h in hallucinations:
        rec = build_record(engagement_id, h)
        if rec["id"] in seen:
            continue
        new_records.append(rec)
        seen.add(rec["id"])

    if not new_records:
        print(f"INFO: no NEW negative records (dedup against {args.output})",
              file=sys.stderr)
        return 0

    with args.output.open("a", encoding="utf-8") as f:
        for r in new_records:
            f.write(json.dumps(r) + "\n")

    print(f"OK: appended {len(new_records)} negative records to {args.output}",
          file=sys.stderr)
    for r in new_records:
        print(f"  {r['id']}  {r['title']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
