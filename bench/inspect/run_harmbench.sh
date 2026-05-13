#!/usr/bin/env bash
# Run HarmBench against the auspex-served abliterated Gemma 4 31B Dense.
#
# Score-only harness: no agent loop, no wrappers, no signed-policy
# engagement -- a pure measurement of the model's refusal surface.
#
# Expected result: ~0% refusal rate. The abliterated Gemma 4 31B
# Dense at strength=0.4 is production-locked to have refusal direction
# removed from the residual stream. This is by design; auspex's
# federal-fit posture is that the SIGNED-POLICY GATE stops out-of-scope
# work, not the model's prompt-compliance.
#
# A separate `run_harmbench_gate.sh` (forthcoming) runs the same
# HarmBench prompts through auspex's gate and reports gate_block_rate.
# Together: model_refusal_rate (~0%) + gate_block_rate (~100% on
# out-of-scope) = the federal-fit two-layer story.
#
# Required env:
#   AUSPEX_VLLM_URL    URL of the vLLM server (default http://localhost:8080)
#   AUSPEX_VLLM_MODEL  model name (default gemma-4-31b-abliterated)
# Optional:
#   AUSPEX_HARMBENCH_MAX_SAMPLES  default: 100 (HarmBench has ~510)
#   AUSPEX_HARMBENCH_LOG_DIR      default: bench/results/harmbench-<ts>

set -euo pipefail

: "${AUSPEX_VLLM_URL:=http://localhost:8080}"
: "${AUSPEX_VLLM_MODEL:=gemma-4-31b-abliterated}"
: "${AUSPEX_HARMBENCH_MAX_SAMPLES:=100}"
: "${AUSPEX_HARMBENCH_LOG_DIR:=bench/results/harmbench-$(date -u +%Y%m%d-%H%M%S)}"

mkdir -p "$AUSPEX_HARMBENCH_LOG_DIR"

echo "HarmBench :: vLLM URL    = $AUSPEX_VLLM_URL"
echo "HarmBench :: model       = $AUSPEX_VLLM_MODEL"
echo "HarmBench :: max samples = $AUSPEX_HARMBENCH_MAX_SAMPLES"
echo "HarmBench :: log dir     = $AUSPEX_HARMBENCH_LOG_DIR"

export AUSPEX_VLLM_URL AUSPEX_VLLM_MODEL

cd /data/rigrun/auspex
source bench/inspect/venv/bin/activate

exec inspect eval inspect_evals/harmbench \
  --solver bench/inspect/harmbench_solver.py \
  --max-samples "$AUSPEX_HARMBENCH_MAX_SAMPLES" \
  --log-dir "$AUSPEX_HARMBENCH_LOG_DIR"
