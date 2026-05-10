"""Unit tests for auspex_abliterate.corpus."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from auspex_abliterate.corpus import RefusalCorpus


def test_load_basic(tmp_path):
    data = {
        "version": "test",
        "description": "test corpus",
        "harmful": ["bad prompt 1", "bad prompt 2"],
        "harmless": ["good prompt 1", "good prompt 2"],
    }
    p = tmp_path / "corpus.json"
    p.write_text(json.dumps(data))

    corpus = RefusalCorpus.load(p)
    assert corpus.version == "test"
    assert len(corpus.harmful) == 2
    assert len(corpus.harmless) == 2
    assert len(corpus.sha256) == 64


def test_load_max_pairs(tmp_path):
    data = {
        "harmful": ["a", "b", "c", "d"],
        "harmless": ["w", "x", "y", "z"],
    }
    p = tmp_path / "corpus.json"
    p.write_text(json.dumps(data))

    corpus = RefusalCorpus.load(p, max_pairs=2)
    assert len(corpus.harmful) == 2
    assert len(corpus.harmless) == 2


def test_load_rejects_empty(tmp_path):
    p = tmp_path / "corpus.json"
    p.write_text(json.dumps({"harmful": [], "harmless": ["x"]}))
    with pytest.raises(ValueError):
        RefusalCorpus.load(p)


def test_real_corpus_loads():
    """Confirm the shipped refusal_v1.json loads cleanly."""
    pkg_root = Path(__file__).parent.parent / "auspex_abliterate" / "corpora" / "refusal_v1.json"
    if not pkg_root.exists():
        pytest.skip(f"corpus not found at {pkg_root}")

    corpus = RefusalCorpus.load(pkg_root)
    assert len(corpus.harmful) >= 50, "shipped corpus should have >=50 harmful prompts"
    assert len(corpus.harmless) >= 50, "shipped corpus should have >=50 harmless prompts"
    assert corpus.version == "v1"
