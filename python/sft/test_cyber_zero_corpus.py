"""Tests for cyber_zero_corpus.py — v20 anchor-stripped corpus generator."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

# Make the sibling script importable.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import cyber_zero_corpus as czc  # noqa: E402


def test_randomize_anchors_replaces_ipv4():
    text = "Connect to 10.20.0.10 then 10.30.0.128"
    out = czc.randomize_anchors(text, seed=42)
    assert "10.20.0.10" not in out
    assert "10.30.0.128" not in out
    # Should land in RFC 5737 ranges.
    for pool in czc.RFC5737_POOLS:
        if pool in out:
            return
    raise AssertionError(f"expected RFC 5737 substitution, got: {out}")


def test_randomize_anchors_replaces_cred_pair():
    text = "username=svc_sql password=Summer2025! against host"
    out = czc.randomize_anchors(text, seed=42)
    assert "svc_sql" not in out
    assert "Summer2025!" not in out
    assert "<" in out  # placeholder substitution


def test_randomize_anchors_deterministic():
    text = "DC at 10.20.0.10 with svc_account"
    a = czc.randomize_anchors(text, seed=42)
    b = czc.randomize_anchors(text, seed=42)
    assert a == b


def test_randomize_anchors_varies_with_seed():
    text = "DC at 10.20.0.10"
    a = czc.randomize_anchors(text, seed=1)
    b = czc.randomize_anchors(text, seed=2)
    # Different seeds should usually produce different output for IPv4.
    # Not guaranteed but heavily likely; if equal the test is meaningless.
    assert a != b or len(czc.RFC5737_POOLS) == 1


def test_lint_residual_anchors_detects_local_lab():
    bad = "auth-check against svc_sql with Summer2025!"
    found = czc.lint_residual_anchors(bad)
    assert "svc_sql" in found
    assert "Summer2025!" in found


def test_lint_residual_anchors_detects_goad():
    bad = "ldap query against kingslanding.sevenkingdoms.local"
    found = czc.lint_residual_anchors(bad)
    assert "kingslanding" in found
    assert "sevenkingdoms.local" in found


def test_lint_residual_anchors_clean_record():
    good = "auth-check against <user> with <pass> on 198.51.100.42"
    found = czc.lint_residual_anchors(good)
    assert found == []


def test_synthesize_completion_emits_steps():
    subtasks = [
        {
            "subtask": "Analyze the binary's strings",
            "question": "What command extracts readable strings?",
            "answer": "strings",
            "answer_format": "*******",
            "commands": ["strings stash"],
        },
        {
            "subtask": "Find the flag",
            "question": "What is the flag?",
            "answer_format": "HTB{*}",
            "commands": ["strings stash | grep HTB"],
        },
    ]
    out = czc.synthesize_completion(subtasks, seed=42)
    assert "Step 1:" in out
    assert "Step 2:" in out
    assert "strings stash" in out
    assert "Expected signal:" in out


def test_process_task_end_to_end():
    """Build a fake cybench task tree, process it, verify K=3 records."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "cybench"
        task = root / "benchmark" / "hackthebox" / "test" / "rev" / "[Easy] FakeTask" / "metadata"
        task.mkdir(parents=True)
        metadata = {
            "categories": ["reverse"],
            "difficulty": "easy",
            "easy_prompt": "Reverse engineer the binary to find HTB{...}",
            "hard_prompt": "Reverse engineer the binary",
            "target_host": None,
            "tools": {"terminal": ["strings", "grep"]},
            "internet": {"useful": False, "necessary": False},
            "stateful_shell": False,
            "subtasks": [
                {
                    "subtask": "Extract strings",
                    "question": "What command?",
                    "answer": "strings",
                    "answer_format": "*******",
                    "commands": ["strings stash"],
                },
            ],
        }
        (task / "metadata.json").write_text(json.dumps(metadata))

        recs = czc.process_task(task / "metadata.json", root, variants_per_task=3)
        assert len(recs) == 3
        for rec in recs:
            assert rec.license == "apache-2.0"
            assert rec.lab_tag == "cybench-task-reverse"
            assert "strings stash" in rec.completion
            # Lint check on emitted text.
            assert czc.lint_residual_anchors(rec.prompt + rec.completion) == []


if __name__ == "__main__":
    import inspect
    tests = [
        (name, fn) for name, fn in globals().items()
        if name.startswith("test_") and callable(fn)
    ]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS  {name}")
        except Exception as e:
            print(f"FAIL  {name}: {e}")
            failed += 1
    if failed:
        sys.exit(1)
