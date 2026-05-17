"""
Tag the v19-final corpus records with lab_tag metadata for the
v0.4.32 engagement-scoped retrieval primitive.

Pattern-based tagging (deterministic, auditable):

  - contains EXAMPLE.LOCAL / example.local         -> local-lab
  - contains 10.20.0.10 / 10.30.0.128 / 10.30.0.191 -> local-lab
  - contains admin-share                            -> local-lab
  - contains svc_sql / Summer2025!                  -> local-lab
  - contains sevenkingdoms.local / 192.168.56       -> goad-light
  - else                                            -> generic

Records that match multiple lab patterns get tagged with the FIRST
matching substrate (local-lab takes precedence over goad-light, since
the v19 corpus was assembled before GOAD; any pre-tagged goad records
are rare and intentional).

Output: corpus/v20-tagged.jsonl with the lab_tag field populated on
every record. Total record count unchanged. Stats printed to stderr
for audit.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path("/data/rigrun/auspex/python/sft/corpus")
INPUT = ROOT / "v19-final.jsonl"
OUTPUT = ROOT / "v20-tagged.jsonl"

# Substring patterns (case-insensitive) that mark a record as
# describing a specific substrate. Order matters: first match wins.
LAB_PATTERNS = [
    ("local-lab", [
        "example.local",
        "10.20.0.10",
        "10.30.0.128",
        "10.30.0.191",
        "admin-share",
        "svc_sql",
        "Summer2025!",
        "Pwn3d!",
        "svc_web",
        "svc_backup",
    ]),
    ("goad-light", [
        "sevenkingdoms.local",
        "north.sevenkingdoms.local",
        "192.168.56.10",
        "192.168.56.11",
        "192.168.56.22",
        "kingslanding",
        "winterfell",
        "castelblack",
    ]),
]


def classify(rec: dict) -> str:
    """Return the lab_tag for this record based on content match."""
    haystack = (
        rec.get("title", "") + " "
        + " ".join(rec.get("tags", [])) + " "
        + rec.get("prompt", "") + " "
        + rec.get("completion", "")
    ).lower()
    for tag, patterns in LAB_PATTERNS:
        for p in patterns:
            if p.lower() in haystack:
                return tag
    return "generic"


def main() -> int:
    if not INPUT.exists():
        print(f"missing input corpus: {INPUT}", file=sys.stderr)
        return 1
    counts: dict[str, int] = {}
    n_total = 0
    with INPUT.open("r", encoding="utf-8") as fi, OUTPUT.open("w", encoding="utf-8") as fo:
        for line in fi:
            line = line.strip()
            if not line:
                continue
            n_total += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                print(f"skip malformed line {n_total}: {e}", file=sys.stderr)
                continue
            tag = classify(rec)
            rec["lab_tag"] = tag
            counts[tag] = counts.get(tag, 0) + 1
            fo.write(json.dumps(rec) + "\n")
    print(f"tagged {n_total} records:", file=sys.stderr)
    for tag, n in sorted(counts.items()):
        print(f"  {tag}: {n} ({100*n/n_total:.1f}%)", file=sys.stderr)
    print(f"output: {OUTPUT}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
