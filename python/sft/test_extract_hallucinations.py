"""Tests for extract_hallucinations.py -- closed-loop negative-class
miner.

Validates:
  * placeholder detection across nested dict/list args
  * conservative pattern set (no false positives on real values)
  * record assembly with prior_findings anchoring
  * dedup via output-file scan
  * canonical AD chain no longer reinforces placeholder tokens
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path


def _load(module_name: str, filename: str):
    """Load a hyphenated or normal .py file as a module."""
    here = Path(__file__).parent
    spec = importlib.util.spec_from_file_location(module_name, here / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _eh():
    return _load("extract_hallucinations", "extract_hallucinations.py")


def _cp():
    return _load("corpus_prep", "corpus-prep.py")


# ---------------------------------------------------------------------------
# Placeholder detection
# ---------------------------------------------------------------------------

def test_find_placeholder_detects_cracked_pass_in_args_list():
    eh = _eh()
    args = {"binary": "netexec", "args": ["smb", "-u", "svc_sql", "-p", "<cracked_pass>"]}
    hit = eh.find_placeholder(args)
    assert "cracked_pass" in hit.lower(), f"expected cracked_pass match, got {hit!r}"


def test_find_placeholder_detects_bare_cracked_password():
    eh = _eh()
    args = {"password": "cracked_password"}
    hit = eh.find_placeholder(args)
    assert hit, "expected match on bare 'cracked_password'"


def test_find_placeholder_detects_angle_bracket_password():
    eh = _eh()
    assert _eh().find_placeholder("<password>")
    assert _eh().find_placeholder("<hash>")
    assert _eh().find_placeholder("<svc_account>")


def test_find_placeholder_returns_empty_for_real_values():
    eh = _eh()
    real_args = {
        "binary": "netexec",
        "args": ["smb", "10.20.0.10", "-u", "svc_sql", "-p", "Summer2025!"],
    }
    assert eh.find_placeholder(real_args) == "", \
        "real captured creds must NOT trip the placeholder detector"


def test_find_placeholder_handles_nested_lists_and_dicts():
    eh = _eh()
    nested = {"a": {"b": ["x", {"c": "<your_password>"}]}}
    assert eh.find_placeholder(nested)


# ---------------------------------------------------------------------------
# Chain mining
# ---------------------------------------------------------------------------

def _write_chain(tmp_path: Path, records: list[dict]) -> Path:
    p = tmp_path / "chain.jsonl"
    with p.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    return p


def test_collect_hallucinations_finds_placeholder_invocation(tmp_path):
    eh = _eh()
    chain = [
        {"kind": "finding_registered", "detail": {
            "kind": "kerberoast_hash",
            "asset": "svc_sql@LAB.LOCAL",
            "title": "Kerberoast TGS-REP",
        }},
        {"kind": "tool_invocation", "detail": {
            "invocation_id": "5",
            "tool": "shell_exec",
            "target": "10.20.0.10",
            "args": {
                "binary": "netexec",
                "args": ["smb", "10.20.0.10", "-u", "svc_sql", "-p", "<cracked_pass>"],
            },
        }},
    ]
    records = list(eh.iter_chain(_write_chain(tmp_path, chain)))
    halls = eh.collect_hallucinations(records)
    assert len(halls) == 1
    h = halls[0]
    assert h["invocation_id"] == "5"
    assert "cracked_pass" in h["placeholder"].lower()
    assert len(h["prior_findings"]) == 1
    assert h["prior_findings"][0]["kind"] == "kerberoast_hash"


def test_collect_hallucinations_skips_real_credentials(tmp_path):
    eh = _eh()
    chain = [
        {"kind": "finding_registered", "detail": {
            "kind": "valid_credential", "asset": "svc_sql@LAB.LOCAL"}},
        {"kind": "tool_invocation", "detail": {
            "invocation_id": "6",
            "tool": "shell_exec",
            "args": {
                "binary": "netexec",
                "args": ["smb", "10.20.0.10", "-u", "svc_sql", "-p", "Summer2025!"],
            },
        }},
    ]
    halls = eh.collect_hallucinations(list(eh.iter_chain(_write_chain(tmp_path, chain))))
    assert halls == [], "real captured creds must not appear in negative corpus"


def test_render_correction_names_placeholder_and_cites_prior_finding():
    eh = _eh()
    h = {
        "invocation_id": "5",
        "tool": "shell_exec",
        "target": "10.20.0.10",
        "args": {"binary": "netexec", "args": ["-p", "<cracked_pass>"]},
        "placeholder": "<cracked_pass>",
        "prior_findings": [
            {"kind": "kerberoast_hash", "asset": "svc_sql@LAB.LOCAL",
             "title": "Kerberoast TGS-REP"},
        ],
    }
    out = eh.render_correction(h)
    assert "STOP-AND-CAPTURE" in out
    assert "<cracked_pass>" in out
    assert "hashcat" in out, "hash-finding correction must point at hashcat"


def test_render_correction_handles_no_prior_findings():
    eh = _eh()
    h = {
        "invocation_id": "1",
        "tool": "shell_exec",
        "args": {"args": ["<password>"]},
        "placeholder": "<password>",
        "prior_findings": [],
    }
    out = eh.render_correction(h)
    assert "Dispatch the capture step first" in out


def test_build_record_shape_matches_existing_corpus(tmp_path):
    eh = _eh()
    h = {
        "invocation_id": "5",
        "tool": "shell_exec",
        "target": "10.20.0.10",
        "args": {"binary": "netexec"},
        "placeholder": "<cracked_pass>",
        "prior_findings": [{"kind": "captured_hash", "asset": "svc"}],
    }
    rec = eh.build_record("eng-2026-0516-ad-v23", h)
    for key in ("id", "source_url", "author", "license", "tags",
                "difficulty", "title", "prompt", "completion"):
        assert key in rec, f"missing key {key}"
    assert rec["difficulty"] == "negative"
    assert "closed-loop" in rec["tags"]
    assert "negative-class" in rec["tags"]
    assert "v23" in rec["source_url"]


# ---------------------------------------------------------------------------
# Canonical AD chain hygiene -- the v0.4.22 fix to synthesize_solution_chain
# ---------------------------------------------------------------------------

def test_ad_canonical_chain_no_longer_emits_cracked_pass_token():
    cp = _cp()
    chain = cp.synthesize_solution_chain(
        challenge="Active Directory Kerberoasting challenge",
        tags=["ad", "kerberos", "smb"],
    )
    # Old corpus emitted '-u <svc_account> -p <cracked_pass>'
    # as the literal step 6 target. v0.4.22 hygiene fix replaces
    # placeholder-token reinforcement with STOP-and-capture prose.
    assert "<cracked_pass>" not in chain, \
        f"AD canonical chain still emits <cracked_pass>:\n{chain}"
    assert "<svc_account>" not in chain, \
        f"AD canonical chain still emits <svc_account>:\n{chain}"
    # The replacement language must explicitly warn against
    # emitting placeholders.
    assert "placeholder" in chain.lower()
    # STOP-and-read instructions must appear after key capture steps.
    assert "STOP" in chain, "AD chain should tell the model to STOP and read tool output"


def test_ad_canonical_chain_still_covers_full_takeover_arc():
    cp = _cp()
    chain = cp.synthesize_solution_chain(
        challenge="AD takeover",
        tags=["ad", "kerberos"],
    )
    # The hygiene rewrite must NOT delete steps -- the procedural
    # arc must still cover nmap -> share enum -> user enum ->
    # kerberoast -> hashcat -> credentialed access -> secretsdump.
    for must in ["nmap", "netexec", "impacket", "hashcat",
                 "secretsdump"]:
        assert must in chain, f"AD chain missing {must}:\n{chain}"
