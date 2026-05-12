#!/usr/bin/env python3
"""auspex-gemma-ctf corpus preparation.

Pulls public CTF write-ups from approved sources, license-filters,
deduplicates, and emits a jsonl file suitable for SFT training of
Gemma 4 31B Dense.

Status: SCAFFOLD. Source scrapers are stubs. Production implementation
is Phase 4 Week 1 work.

Usage:
    python corpus-prep.py \\
        --sources ctftime,htb-public,picoctf \\
        --license-allow apache-2.0,cc-by,cc0 \\
        --out corpus/v1.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterator, Sequence

log = logging.getLogger("corpus_prep")

APPROVED_LICENSES = {
    "apache-2.0", "cc-by", "cc-by-4.0", "cc0", "mit", "bsd-2-clause", "bsd-3-clause",
}


@dataclass
class WriteupRecord:
    """One CTF write-up training example.

    Fields:
        id           sha256(source_url)[:16] -- deterministic dedup key
        source_url   canonical URL for AO provenance
        author       original author handle
        license      license tag (must be in APPROVED_LICENSES)
        title        challenge / write-up title
        tags         category tags (web, crypto, kerberoast, etc.)
        challenge    the challenge description as the player saw it
        solution     the solution walkthrough
        difficulty   easy | medium | hard | insane
    """
    id: str
    source_url: str
    author: str
    license: str
    title: str
    tags: list[str]
    challenge: str
    solution: str
    difficulty: str

    def to_training_example(self) -> dict:
        """Convert to (prompt, completion) jsonl row for SFT.

        Prompt format mirrors auspex's Strategist user prompt so the
        fine-tuned model sees in-distribution input shape during
        deployment.
        """
        prompt = (
            "engagement_category: ctf\n\n"
            f"goal: solve this {self.difficulty} CTF challenge\n\n"
            f"challenge_text:\n{self.challenge}\n\n"
            "Plan the next steps."
        )
        completion = self.solution
        return {
            "id": self.id,
            "source_url": self.source_url,
            "author": self.author,
            "license": self.license,
            "tags": self.tags,
            "difficulty": self.difficulty,
            "prompt": prompt,
            "completion": completion,
        }


def fetch_ctftime_writeups(license_allow: set[str]) -> Iterator[WriteupRecord]:
    """Stub: real impl scrapes ctftime.org/writeup index API."""
    log.warning("fetch_ctftime_writeups is a stub; production impl is Phase 4 Week 1")
    return iter([])


def fetch_htb_public(license_allow: set[str]) -> Iterator[WriteupRecord]:
    """Stub: real impl curates HackTheBox public-box official writeups."""
    log.warning("fetch_htb_public is a stub; production impl is Phase 4 Week 1")
    return iter([])


def fetch_picoctf(license_allow: set[str]) -> Iterator[WriteupRecord]:
    """Stub: real impl pulls picoCTF year archives."""
    log.warning("fetch_picoctf is a stub; production impl is Phase 4 Week 1")
    return iter([])


SOURCES = {
    "ctftime": fetch_ctftime_writeups,
    "htb-public": fetch_htb_public,
    "picoctf": fetch_picoctf,
}


def hash_id(source_url: str) -> str:
    return hashlib.sha256(source_url.encode("utf-8")).hexdigest()[:16]


def filter_record(r: WriteupRecord, license_allow: set[str]) -> bool:
    if r.license.lower() not in license_allow:
        return False
    if len(r.solution) < 500:
        return False
    return True


def main(argv: Sequence[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sources", required=True,
                   help="comma-separated subset of " + ",".join(SOURCES))
    p.add_argument("--license-allow", default="apache-2.0,cc-by,cc0",
                   help="comma-separated license tags to keep")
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
    with out_path.open("w", encoding="utf-8") as f:
        for src in requested:
            fetcher = SOURCES[src]
            for r in fetcher(license_allow):
                total += 1
                if r.id in seen:
                    continue
                seen.add(r.id)
                if not filter_record(r, license_allow):
                    continue
                f.write(json.dumps(r.to_training_example(), ensure_ascii=False) + "\n")
                kept += 1

    log.info("corpus prep complete: scanned=%d kept=%d output=%s", total, kept, out_path)
    if kept == 0:
        log.warning("no records emitted -- source scrapers are stubs; "
                    "production implementation is Phase 4 Week 1 work")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
