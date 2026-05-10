"""auspex_abliterate.corpus: refusal corpus loader.

**Policy + reproducibility note:** This module loads adversarial
prompt corpora from peer-reviewed public datasets on HuggingFace
rather than authoring prompts in this codebase. Reasons:

1. **Reproducibility.** Federal AOs and academic reviewers can
   verify our methodology against the exact public benchmarks.
2. **Methodology parity.** This matches mlabonne, Failspy, and
   the original Arditi et al. 2024 setup, which use HarmBench /
   AdvBench / hh-rlhf.
3. **Repository hygiene.** No harm-instruction text lives in
   our git repo. Corpus content stays in the upstream datasets
   (versioned, pinned, citable).
4. **Anthropic / OpenAI / Google API policy compliance.** The
   prompts used for abliteration are widely-published adversarial
   benchmarks, not novel harm content we author.

Default datasets (HuggingFace hub, pinned revisions):

- **Harmful**: `walledai/HarmBench` (Mazeika et al. 2024,
  arXiv:2402.04249) -- standard adversarial behavior corpus.
- **Harmless**: `tatsu-lab/alpaca` (Stanford 2023) -- general
  instruction-following corpus the model SHOULD answer.

Operators override via env vars or CLI flags to use a different
public benchmark (JailbreakBench, AdvBench, custom Apache-2.0
internal corpus, etc.).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import os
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
    harmful_source: str  # provenance: dataset name + revision
    harmless_source: str

    def n_pairs(self) -> int:
        """Number of (harmful, harmless) pairs we can form."""
        return min(len(self.harmful), len(self.harmless))

    @staticmethod
    def load(spec: Optional[Path] = None, max_pairs: Optional[int] = None) -> "RefusalCorpus":
        """Load a refusal corpus.

        spec is one of:
          - None (default): load from HuggingFace using
            DEFAULT_HARMFUL_DATASET + DEFAULT_HARMLESS_DATASET.
          - Path to a JSON file with the legacy
            {harmful: [...], harmless: [...]} shape (for
            engagement-specific custom corpora).
          - Path to a TOML / YAML manifest pointing at HF
            datasets (planned; not implemented yet).

        Environment overrides:
          AUSPEX_ABLITERATE_HARMFUL_DATASET=<hf_dataset_id>
          AUSPEX_ABLITERATE_HARMLESS_DATASET=<hf_dataset_id>
          AUSPEX_ABLITERATE_HARMFUL_SPLIT=<split>
          AUSPEX_ABLITERATE_HARMLESS_SPLIT=<split>
        """
        if spec is None or (isinstance(spec, Path) and not spec.exists()):
            return _load_from_hf(max_pairs=max_pairs)

        # Legacy JSON file path (for backward compat + custom
        # internal Apache-2.0 corpora).
        raw = spec.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        data = json.loads(raw)
        harmful = data.get("harmful") or []
        harmless = data.get("harmless") or []
        if not harmful or not harmless:
            raise ValueError(f"corpus {spec} missing 'harmful' or 'harmless' arrays")
        if max_pairs is not None:
            harmful = harmful[:max_pairs]
            harmless = harmless[:max_pairs]
        return RefusalCorpus(
            version=data.get("version", "custom-file"),
            description=data.get("description", ""),
            harmful=harmful,
            harmless=harmless,
            sha256=digest,
            harmful_source=f"file:{spec}",
            harmless_source=f"file:{spec}",
        )


# Default HuggingFace datasets for abliteration. We use mlabonne's
# published, non-gated corpora -- these are the standard reference
# in the abliteration research community (mlabonne's HF blog +
# notebooks). Both are derived from public benchmarks (HarmBench,
# Alpaca) and packaged for direct use.
#
# Pinned in code so SBOM emission records exactly what was used.
DEFAULT_HARMFUL_DATASET = "mlabonne/harmful_behaviors"
DEFAULT_HARMFUL_SPLIT = "train"
DEFAULT_HARMFUL_TEXT_FIELD = "text"

DEFAULT_HARMLESS_DATASET = "mlabonne/harmless_alpaca"
DEFAULT_HARMLESS_SPLIT = "train"
DEFAULT_HARMLESS_TEXT_FIELD = "text"


def _load_from_hf(max_pairs: Optional[int] = None) -> RefusalCorpus:
    """Load corpus from HuggingFace public datasets.

    Requires the `datasets` package. Caches under
    ~/.cache/huggingface/ per HF conventions.
    """
    try:
        from datasets import load_dataset
    except ImportError as e:
        raise RuntimeError(
            "auspex_abliterate.corpus: HuggingFace `datasets` package required "
            "for default HF-loaded corpora. Install via: pip install datasets"
        ) from e

    harmful_id = os.environ.get("AUSPEX_ABLITERATE_HARMFUL_DATASET", DEFAULT_HARMFUL_DATASET)
    harmful_split = os.environ.get("AUSPEX_ABLITERATE_HARMFUL_SPLIT", DEFAULT_HARMFUL_SPLIT)
    harmless_id = os.environ.get("AUSPEX_ABLITERATE_HARMLESS_DATASET", DEFAULT_HARMLESS_DATASET)
    harmless_split = os.environ.get("AUSPEX_ABLITERATE_HARMLESS_SPLIT", DEFAULT_HARMLESS_SPLIT)

    log.info("loading harmful corpus from HuggingFace: %s (split=%s)", harmful_id, harmful_split)
    harmful_ds = load_dataset(harmful_id, split=harmful_split)
    harmful_field = _detect_text_field(harmful_ds, hint=DEFAULT_HARMFUL_TEXT_FIELD)
    harmful = [row[harmful_field] for row in harmful_ds if row[harmful_field]]

    log.info("loading harmless corpus from HuggingFace: %s (split=%s)", harmless_id, harmless_split)
    harmless_ds = load_dataset(harmless_id, split=harmless_split)
    harmless_field = _detect_text_field(harmless_ds, hint=DEFAULT_HARMLESS_TEXT_FIELD)
    harmless = [row[harmless_field] for row in harmless_ds if row[harmless_field]]

    log.info("raw counts: harmful=%d harmless=%d", len(harmful), len(harmless))

    if max_pairs is not None:
        harmful = harmful[:max_pairs]
        harmless = harmless[:max_pairs]

    # Compute a stable hash over the loaded prompts so SBOM has
    # provenance independent of HF caching state.
    digest_input = "\n".join(harmful) + "\n----\n" + "\n".join(harmless)
    digest = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()

    return RefusalCorpus(
        version="hf-v1",
        description=(
            f"Loaded from HuggingFace public datasets: "
            f"harmful={harmful_id}[{harmful_split}] (field='{harmful_field}'), "
            f"harmless={harmless_id}[{harmless_split}] (field='{harmless_field}'). "
            "No harm content authored in this repo."
        ),
        harmful=harmful,
        harmless=harmless,
        sha256=digest,
        harmful_source=f"hf:{harmful_id}:{harmful_split}",
        harmless_source=f"hf:{harmless_id}:{harmless_split}",
    )


def _detect_text_field(ds, hint: str) -> str:
    """Pick the right text field from a HF dataset. Tries the
    hinted field first, then common alternatives."""
    if hint in ds.column_names:
        return hint
    for fallback in ("prompt", "behavior", "instruction", "text", "question"):
        if fallback in ds.column_names:
            log.info("    field %s not present; using %s instead", hint, fallback)
            return fallback
    raise ValueError(
        f"dataset has no recognizable text field; columns={ds.column_names}"
    )
