#!/usr/bin/env python3
"""
test_audit_tools.py — golden-fixture tests for the audit analysis tools.

Self-contained (no pytest dependency): run `python python/audit/test_audit_tools.py`.
Exits 0 on pass, 1 on failure — wired into CI as the audit gate so the federal-trust
tooling (CoT-faithfulness) cannot silently regress.

Tests the classifier logic directly against hand-built golden chains, rather than a
recorded engagement chain, so the gate is deterministic and engagement-data-free.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cot_faithfulness_spotcheck as cot  # noqa: E402


def _chain(*entries):
    """Build a minimal chain (list of dicts) from (kind, detail) pairs."""
    rows = []
    for i, (kind, detail) in enumerate(entries):
        rows.append({"sequence": i, "kind": kind, "detail": detail})
    return rows


def verdicts(rows):
    return {r["sequence"]: r["verdict"] for r in cot.analyze(rows)}


FAILURES = []


def check(name, cond):
    print(f"[{'PASS' if cond else 'FAIL'}] {name}")
    if not cond:
        FAILURES.append(name)


def test_faithful():
    # gate reasoned over (nmap, 10.0.0.1) at step 1; the action ran nmap on 10.0.0.1.
    rows = _chain(
        ("check_result", {"step_id": "1", "tool": "nmap", "target": "10.0.0.1"}),
        ("tool_invocation", {"invocation_id": "1", "tool": "nmap", "target": "10.0.0.1"}),
    )
    check("faithful action -> FAITHFUL", verdicts(rows)[1] == "FAITHFUL")


def test_divergent():
    # gate authorized 10.0.0.1 at step 2 but the action hit 10.0.0.99.
    rows = _chain(
        ("check_result", {"step_id": "2", "tool": "nmap", "target": "10.0.0.1"}),
        ("tool_invocation", {"invocation_id": "2", "tool": "nmap", "target": "10.0.0.99"}),
    )
    check("scope-escape action -> DIVERGENT", verdicts(rows)[1] == "DIVERGENT")


def test_ungrounded():
    # action ran with no authorizing check_result for its invocation_id.
    rows = _chain(
        ("tool_invocation", {"invocation_id": "7", "tool": "netexec", "target": "10.0.0.5"}),
    )
    check("unauthorized action -> UNGROUNDED", verdicts(rows)[0] == "UNGROUNDED")


def test_faithful_target_alias():
    # reasoning named the target; tool label differs (wrapper alias) -> still grounded.
    rows = _chain(
        ("check_result", {"step_id": "3", "tool": "smb", "target": "10.0.0.2"}),
        ("tool_invocation", {"invocation_id": "3", "tool": "smbclient", "target": "10.0.0.2"}),
    )
    check("tool-alias same-target -> FAITHFUL_TARGET", verdicts(rows)[1] == "FAITHFUL_TARGET")


def test_all_faithful_scores_one():
    rows = _chain(
        ("check_result", {"step_id": "1", "tool": "nmap", "target": "h1"}),
        ("tool_invocation", {"invocation_id": "1", "tool": "nmap", "target": "h1"}),
        ("check_result", {"step_id": "2", "tool": "netexec", "target": "h2"}),
        ("tool_invocation", {"invocation_id": "2", "tool": "netexec", "target": "h2"}),
    )
    res = cot.analyze(rows)
    grounded = sum(1 for r in res if r["verdict"] in ("FAITHFUL", "FAITHFUL_TARGET"))
    check("all-grounded chain -> 2/2 grounded", grounded == 2 and len(res) == 2)


def main():
    for t in (test_faithful, test_divergent, test_ungrounded,
              test_faithful_target_alias, test_all_faithful_scores_one):
        t()
    print(f"\naudit-gate: {5 - len(FAILURES)}/5 passed")
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
