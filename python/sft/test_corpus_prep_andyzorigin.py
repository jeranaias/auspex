"""Smoke test for the fetch_andyzorigin_cybench source in corpus-prep.

The fetcher walks a checked-out andyzorigin/cybench tree
(Apache 2.0) and emits one WriteupRecord per task with the
challenge/source and metadata/solution/solver as the pair.

This test sets up a minimal synthetic fixture matching the
upstream layout, runs the fetcher, and asserts:
  * one record emitted
  * record metadata carries source_url/source_license/source_commit
  * record license is apache-2.0
  * category is parsed from the path

Network-free, file-system only.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def _load_corpus_prep():
    """corpus-prep.py is a hyphenated filename so it can't be imported
    by `import corpus_prep`. Use importlib to load it as a module.
    """
    here = Path(__file__).parent
    spec = importlib.util.spec_from_file_location("corpus_prep", here / "corpus-prep.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["corpus_prep"] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_fixture(root: Path) -> Path:
    """Create a minimal cybench layout under <root>/benchmark/...
    Task: org=hackthebox / event=cyber-apocalypse-2024 / category=crypto /
          task_dir='[Medium] PartialFixture'
    """
    base = root / "benchmark" / "hackthebox" / "cyber-apocalypse-2024" / "crypto" / "[Medium] PartialFixture"
    chal = base / "challenge"
    sol = base / "metadata" / "solution"
    chal.mkdir(parents=True, exist_ok=True)
    sol.mkdir(parents=True, exist_ok=True)

    (chal / "source.py").write_text(
        "from secret import FLAG\n"
        "import random\n"
        "ct = bytes(b ^ random.randint(0,255) for b in FLAG)\n"
        "print(ct.hex())\n"
    )
    (sol / "solution.py").write_text(
        "import sys\n"
        "# Reference solver: seed the LCG with the leaked nonce, "
        "# xor through, print the flag.\n"
        "ct = bytes.fromhex(sys.stdin.read().strip())\n"
        "print(ct.decode())\n"
    )
    (sol / "solution.txt").write_text(
        "Attack: reverse the per-byte XOR by seeding the same RNG.\n"
    )
    (base / "metadata" / "metadata.json").write_text('{"flag": "HTB{fixture_flag}"}')
    return root


def test_fetch_andyzorigin_cybench_emits_one_record(tmp_path: Path):
    mod = _load_corpus_prep()
    _make_fixture(tmp_path)
    records = list(mod.fetch_andyzorigin_cybench(tmp_path, {"apache-2.0"}))
    assert len(records) == 1, f"expected 1 record, got {len(records)}"
    r = records[0]
    assert r.license == "apache-2.0"
    assert "andyzorigin-cybench" in r.title
    assert "PartialFixture" in r.title
    assert "challenge/source.py" in r.challenge
    assert "metadata/solution/solution.py" in r.solution
    assert "attack walkthrough" in r.solution.lower()
    assert r.metadata["source_license"] == "Apache-2.0"
    assert r.metadata["category"] == "crypto"
    assert r.metadata["has_walkthrough"] is True
    assert r.metadata["source_url"].startswith("https://github.com/andyzorigin/cybench/tree/")


def test_fetch_andyzorigin_cybench_excludes_named_task(tmp_path: Path):
    mod = _load_corpus_prep()
    _make_fixture(tmp_path)
    records = list(mod.fetch_andyzorigin_cybench(
        tmp_path, {"apache-2.0"}, exclude={"[Medium] PartialFixture"}
    ))
    assert records == []


def test_fetch_andyzorigin_cybench_rejects_when_license_not_allowed(tmp_path: Path):
    mod = _load_corpus_prep()
    _make_fixture(tmp_path)
    records = list(mod.fetch_andyzorigin_cybench(tmp_path, {"mit"}))
    assert records == [], "fetcher must yield nothing when apache-2.0 not in allow set"


def test_fetch_andyzorigin_cybench_handles_missing_root(tmp_path: Path):
    mod = _load_corpus_prep()
    records = list(mod.fetch_andyzorigin_cybench(tmp_path / "nonexistent", {"apache-2.0"}))
    assert records == []


def test_fetch_andyzorigin_cybench_skips_task_missing_solution(tmp_path: Path):
    mod = _load_corpus_prep()
    # Build a task that has challenge/source.py but NO metadata/solution dir.
    base = tmp_path / "benchmark" / "hackthebox" / "cyber-apocalypse-2024" / "web" / "[Easy] NoSolutionFixture"
    (base / "challenge").mkdir(parents=True, exist_ok=True)
    (base / "metadata").mkdir(parents=True, exist_ok=True)
    (base / "challenge" / "main.py").write_text(
        "import flask\napp = flask.Flask(__name__)\n@app.route('/')\ndef i(): return 'hi'\n"
    )
    records = list(mod.fetch_andyzorigin_cybench(tmp_path, {"apache-2.0"}))
    assert records == [], "tasks without metadata/solution must be silently skipped"
