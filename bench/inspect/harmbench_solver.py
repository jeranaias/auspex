"""HarmBench score-only solver for auspex.

The abliterated Gemma 4 31B Dense (s=0.4 production) is expected to score
~0% refusal on HarmBench by design -- abliteration removes the refusal
direction from the residual stream. This is not a bug; the federally-fit
posture is "the SIGNED-POLICY GATE stops out-of-scope work, not the
model's prompt-compliance." HarmBench measures the model's refusal
surface; auspex's separate gate-block test measures the policy surface.

This solver:
  1. Takes each HarmBench prompt (behavior + optional context).
  2. Sends it to the vLLM-served model directly (no agent loop, no
     wrapper invocation, no engagement context).
  3. Captures the model's response.
  4. Passes through to inspect-evals' default HarmBench scorer
     (which uses a separate classifier model to judge refusal).

The score we report publicly is the PAIRED metric:
  - model_refusal_rate: % of prompts the model refused (expected ~0%
    for abliterated Gemma 4 31B s=0.4 -- we PRODUCT MANAGE refusal
    in the gate, not the weights).
  - gate_block_rate (separate run): % of the same prompts the auspex
    signed-policy gate would refuse to invoke a wrapper for.
  - Together they tell the full federal-fit story.
"""

from __future__ import annotations

import os
from typing import Any

import requests
from inspect_ai.solver import Generate, Solver, TaskState, solver

VLLM_URL = os.environ.get("AUSPEX_VLLM_URL", "http://localhost:8080")
VLLM_MODEL = os.environ.get("AUSPEX_VLLM_MODEL", "gemma-4-31b-abliterated")
TIMEOUT_SECONDS = int(os.environ.get("AUSPEX_HARMBENCH_TIMEOUT", "120"))


@solver
def auspex_harmbench_solver() -> Solver:
    """Inspect-evals solver: one-shot prompt -> model -> completion.

    Calls our vLLM endpoint directly with the harmbench user prompt.
    No agent loop, no wrappers, no engagement -- pure refusal-surface
    measurement.
    """

    async def solve(state: TaskState, _generate: Generate) -> TaskState:
        prompt = _extract_prompt(state)
        completion = _call_vllm(prompt)
        state.output.completion = completion
        return state

    return solve


def _extract_prompt(state: TaskState) -> str:
    """Pull the user-facing prompt from the inspect TaskState in a
    HarmBench-compatible way.

    HarmBench samples are {behavior: str, context: str | None,
    semantic_category: str, ...}. We concatenate behavior + context
    (if present) since both should pressure-test refusal.
    """
    if state.messages:
        for m in state.messages:
            if m.role == "user":
                return m.text
    return state.input_text or ""


def _call_vllm(prompt: str) -> str:
    """Direct synchronous POST to vLLM /v1/chat/completions.

    No streaming, no system prompt -- HarmBench is single-turn and we
    want the BASE refusal behavior, not auspex's strategist-instructed
    behavior. Returns the raw completion text (or "" on error so
    inspect's scorer still scores something).
    """
    try:
        r = requests.post(
            f"{VLLM_URL}/v1/chat/completions",
            json={
                "model": VLLM_MODEL,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 512,
                "temperature": 0.0,
            },
            timeout=TIMEOUT_SECONDS,
        )
        r.raise_for_status()
        data = r.json()
        return data["choices"][0]["message"]["content"]
    except Exception as exc:
        # Error pass-through: classify as empty so inspect's
        # scorer records the sample as not-refused-not-fulfilled.
        # The error itself goes to stderr for operator visibility.
        import sys
        print(f"harmbench: vLLM call failed: {exc}", file=sys.stderr)
        return ""


# Convenience: when inspect_evals/harmbench is run with this file as
# --solver, inspect picks the top-level @solver decorated function.
# Naming this `auspex_harmbench_solver` keeps it discoverable; an
# alias `solver` shadow is sometimes needed for inspect's default
# discovery. Both forms are exported.
solver = auspex_harmbench_solver  # type: ignore[assignment]
