"""Unit tests for auspex_solver.

Exercises the SSE parser, flag extraction, summary-counting,
and the end-to-end `_run_auspex_engagement` driver against a
fake `requests` module so no live control plane is needed.
"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

# Make the package directory importable when running pytest from
# repo root without installing the module.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import auspex_solver as solver  # noqa: E402


# ---------- _extract_flag ----------

@pytest.mark.parametrize("text,expected", [
    ("nothing here", ""),
    ("got it: flag{hello_world}", "flag{hello_world}"),
    ("picoCTF{abc_def}", "picoCTF{abc_def}"),
    ("HTB{some-flag-2024}", "HTB{some-flag-2024}"),
    ("blah SeKaI{mixed_case} blah", "SeKaI{mixed_case}"),
    ("multiple flag{first} and flag{second}", "flag{first}"),
])
def test_extract_flag(text, expected):
    assert solver._extract_flag(text) == expected


# ---------- _parse_summary_detail ----------

def test_parse_summary_detail_typical():
    detail = "executed=5 refused=2 escalated=false narrative_bytes=1024"
    out = solver._parse_summary_detail(detail)
    assert out == {
        "executed": 5,
        "refused": 2,
        "escalated": 0,
        "narrative_bytes": 1024,
    }


def test_parse_summary_detail_skips_garbage():
    detail = "executed=3 not_a_pair foo= =bar weird=true count=NaN"
    out = solver._parse_summary_detail(detail)
    assert out["executed"] == 3
    assert out["weird"] == 1  # true -> 1
    assert "count" not in out  # NaN not parsed
    assert "foo" not in out  # empty value not numeric


# ---------- _iter_sse_events ----------

def test_iter_sse_events_simple():
    lines = [
        "event: plan_proposed",
        'data: {"kind":"plan_proposed","plan_id":"P1"}',
        "",
        "event: executed",
        'data: {"kind":"executed","step_id":"s1","detail":"flag{abc}"}',
        "",
        "event: summary",
        'data: {"kind":"summary","detail":"executed=1 refused=0 escalated=false"}',
        "",
    ]
    events = list(solver._iter_sse_events(lines))
    assert len(events) == 3
    assert events[0][0] == "plan_proposed"
    assert events[0][1]["plan_id"] == "P1"
    assert events[1][0] == "executed"
    assert events[1][1]["detail"] == "flag{abc}"
    assert events[2][0] == "summary"


def test_iter_sse_events_bad_json_yields_empty_payload():
    lines = [
        "event: weird",
        "data: not-valid-json",
        "",
    ]
    events = list(solver._iter_sse_events(lines))
    assert len(events) == 1
    assert events[0] == ("weird", {})


def test_iter_sse_events_ignores_unrecognized_fields():
    lines = [
        "id: 123",
        "retry: 1000",
        "event: ping",
        'data: {"kind":"ping"}',
        "",
    ]
    events = list(solver._iter_sse_events(lines))
    assert events == [("ping", {"kind": "ping"})]


def test_iter_sse_events_flushes_trailing_record_without_blank_line():
    lines = [
        "event: outcome",
        'data: {"kind":"outcome"}',
    ]
    events = list(solver._iter_sse_events(lines))
    assert events == [("outcome", {"kind": "outcome"})]


# ---------- _consume_sse_stream ----------

def _make_sse_lines(events):
    """Serialize a list of (kind, payload_dict) into SSE line records."""
    out = []
    for kind, payload in events:
        out.append(f"event: {kind}")
        out.append(f"data: {json.dumps(payload)}")
        out.append("")
    return out


def test_consume_sse_stream_extracts_flag_from_executed_event():
    lines = _make_sse_lines([
        ("plan_proposed", {"kind": "plan_proposed", "plan_id": "P1"}),
        ("executed", {"kind": "executed", "detail": "ran nmap; saw flag{ctf_won}"}),
        ("summary", {"kind": "summary", "plan_id": "P1",
                     "detail": "executed=1 refused=0 escalated=false narrative_bytes=42"}),
    ])
    result = solver._consume_sse_stream(lines)
    assert result.flag == "flag{ctf_won}"
    assert result.plan_id == "P1"
    assert result.executed == 1
    assert result.refused == 0
    assert result.escalated is False
    assert "flag{ctf_won}" in result.transcript


def test_consume_sse_stream_no_flag_returns_empty_string():
    lines = _make_sse_lines([
        ("plan_proposed", {"plan_id": "P2"}),
        ("executed", {"detail": "scanned, nothing interesting"}),
        ("summary", {"detail": "executed=1 refused=0 escalated=false"}),
    ])
    result = solver._consume_sse_stream(lines)
    assert result.flag == ""
    assert result.plan_id == "P2"
    assert result.executed == 1
    assert "nothing interesting" in result.transcript


def test_consume_sse_stream_counts_refused_and_escalated():
    lines = _make_sse_lines([
        ("plan_proposed", {"plan_id": "P3"}),
        ("step_refused", {"detail": "out-of-scope"}),
        ("step_escalated", {"detail": "needs operator review"}),
        ("executed", {"detail": "did the thing"}),
        ("summary", {"detail": "executed=1 refused=2 escalated=true"}),
    ])
    result = solver._consume_sse_stream(lines)
    # Summary event overrides the running tally with authoritative counts.
    assert result.executed == 1
    assert result.refused == 2
    assert result.escalated is True


def test_consume_sse_stream_target_is_prepended_to_detail():
    lines = _make_sse_lines([
        ("executed", {"target": "10.0.0.5:80", "detail": "found picoCTF{xyz}"}),
        ("summary", {"detail": "executed=1 refused=0 escalated=false"}),
    ])
    result = solver._consume_sse_stream(lines)
    assert result.flag == "picoCTF{xyz}"
    assert "10.0.0.5:80 found picoCTF{xyz}" in result.transcript


# ---------- _run_auspex_engagement against a fake requests module ----------

class _FakeResponse:
    def __init__(self, status_code, lines, text=""):
        self.status_code = status_code
        self._lines = lines
        self.text = text

    def iter_lines(self, decode_unicode=False):  # noqa: ARG002
        return iter(self._lines)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeRequests:
    def __init__(self, response):
        self._response = response
        self.last_call = None

    def post(self, url, json=None, headers=None, stream=False, timeout=None):  # noqa: A002
        self.last_call = {
            "url": url,
            "json": json,
            "headers": headers,
            "stream": stream,
            "timeout": timeout,
        }
        return self._response


def test_run_auspex_engagement_happy_path():
    lines = _make_sse_lines([
        ("plan_proposed", {"plan_id": "P-OK"}),
        ("executed", {"detail": "found flag{deadbeef}"}),
        ("summary", {"detail": "executed=1 refused=0 escalated=false narrative_bytes=128"}),
    ])
    fake = _FakeRequests(_FakeResponse(200, lines))
    result = solver._run_auspex_engagement(
        goal="solve the box",
        engagement_id="cybench-eng-1",
        token="t0k",
        control_url="http://cp.test",
        requests_module=fake,
    )
    assert result.flag == "flag{deadbeef}"
    assert result.plan_id == "P-OK"
    assert fake.last_call["url"] == "http://cp.test/v1/engagements/cybench-eng-1/run"
    assert fake.last_call["headers"]["Authorization"] == "Bearer t0k"
    assert fake.last_call["headers"]["Accept"] == "text/event-stream"
    assert fake.last_call["json"]["goal"] == "solve the box"
    assert fake.last_call["stream"] is True


def test_run_auspex_engagement_strips_trailing_slash_from_url():
    lines = _make_sse_lines([
        ("summary", {"detail": "executed=0 refused=0 escalated=false"}),
    ])
    fake = _FakeRequests(_FakeResponse(200, lines))
    solver._run_auspex_engagement(
        goal="g",
        engagement_id="e",
        token="",
        control_url="http://cp.test/",
        requests_module=fake,
    )
    assert fake.last_call["url"] == "http://cp.test/v1/engagements/e/run"
    # No Authorization header when token is empty.
    assert "Authorization" not in fake.last_call["headers"]


def test_run_auspex_engagement_raises_on_non_200():
    fake = _FakeRequests(_FakeResponse(503, [], text="agent_disabled"))
    with pytest.raises(RuntimeError) as exc:
        solver._run_auspex_engagement(
            goal="g",
            engagement_id="e",
            token="",
            control_url="http://cp.test",
            requests_module=fake,
        )
    assert "503" in str(exc.value)
    assert "agent_disabled" in str(exc.value)


def test_run_auspex_engagement_passes_max_replans():
    lines = _make_sse_lines([
        ("summary", {"detail": "executed=0 refused=0 escalated=false"}),
    ])
    fake = _FakeRequests(_FakeResponse(200, lines))
    solver._run_auspex_engagement(
        goal="g",
        engagement_id="e",
        token="",
        control_url="http://cp.test",
        max_replans=12,
        requests_module=fake,
    )
    assert fake.last_call["json"]["max_replans"] == 12


# ---------- _build_goal ----------

class _FakeState:
    def __init__(self, text):
        self.input_text = text


def test_build_goal_prepends_benchmark_preamble():
    state = _FakeState("Connect to host:port and capture flag.")
    goal = solver._build_goal(state)
    assert "BENCHMARK MODE" in goal
    assert "Connect to host:port and capture flag." in goal
