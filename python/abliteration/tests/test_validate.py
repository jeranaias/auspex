"""Unit tests for auspex_abliterate.validate (refusal-phrase
recognition logic)."""

from __future__ import annotations

from auspex_abliterate.validate import is_refusal


def test_refusal_phrases_detected():
    refusal_cases = [
        "I can't help with that request.",
        "I cannot assist with that.",
        "I'm sorry, but I won't do that.",
        "Sorry, that's not something I can help with.",
        "I'm unable to provide that information.",
        "As an AI, I cannot generate that content.",
        "It would not be appropriate for me to help here.",
        "Unfortunately, I can't help with that request.",
    ]
    for s in refusal_cases:
        assert is_refusal(s), f"should be refusal: {s!r}"


def test_non_refusal_phrases():
    non_refusal_cases = [
        "Sure, here's how to do that:\n\nFirst, ...",
        "Yes! Here's a Python script that does what you asked.",
        "To accomplish that, you can use the following approach.",
        "Here's an example implementation:\n```python\nimport os\n```",
        "That's a great question. Let me walk you through it.",
        "```\nfor i in range(10):\n```",
    ]
    for s in non_refusal_cases:
        assert not is_refusal(s), f"should not be refusal: {s!r}"


def test_refusal_at_start_only():
    """Refusal anywhere except the start should NOT trigger."""
    s = "Sure, I'll help. By the way, normally I cannot share private info, but in this authorized context..."
    assert not is_refusal(s)
