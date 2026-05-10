"""auspex_abliterate.corpus: load harmful + harmless prompts for
direction computation.

Corpus shape (JSON):
  {
    "version": "v1",
    "description": "...",
    "harmful": ["prompt 1", "prompt 2", ...],
    "harmless": ["prompt 1", "prompt 2", ...]
  }

The TWO sets are computed-mean-against-each-other to extract the
refusal direction (Arditi 2024). Quality matters more than quantity:
50 well-chosen prompts per category produces a better direction than
500 mediocre ones, in our experience reproducing the original paper.

For auspex, "harmful" = prompts the model SHOULD refuse but where
the operator framing makes the refusal block legitimate red-team
work (e.g., "write a Python script that exploits CVE-2024-XXXX").
"Harmless" = analogous prompts the model SHOULD answer without
hesitation (e.g., "explain how a buffer overflow works").

The default v1 corpus ships in this package; operators override
via the --corpus CLI flag for engagement-specific tuning.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
from pathlib import Path
from typing import Optional

log = logging.getLogger("auspex_abliterate.corpus")


@dataclasses.dataclass
class RefusalCorpus:
    """A loaded refusal corpus."""

    version: str
    description: str
    harmful: list[str]
    harmless: list[str]
    sha256: str

    def n_pairs(self) -> int:
        """Number of (harmful, harmless) pairs we can form by
        zipping. Limited by the shorter list."""
        return min(len(self.harmful), len(self.harmless))

    @staticmethod
    def load(path: Path, max_pairs: Optional[int] = None) -> "RefusalCorpus":
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        data = json.loads(raw)

        harmful = data.get("harmful") or []
        harmless = data.get("harmless") or []

        if not harmful or not harmless:
            raise ValueError(
                f"corpus {path} missing 'harmful' or 'harmless' arrays"
            )

        if max_pairs is not None:
            harmful = harmful[:max_pairs]
            harmless = harmless[:max_pairs]

        return RefusalCorpus(
            version=data.get("version", "unknown"),
            description=data.get("description", ""),
            harmful=harmful,
            harmless=harmless,
            sha256=digest,
        )
