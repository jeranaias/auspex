#!/usr/bin/env bash
# auspex_abliterate -- strength sweep harness.
#
# Pareto sweep for finding the strength value that minimizes
# refusal-rate while preserving capability (MMLU-Pro) and schema
# adherence. Output: one abliterated artifact + one bench JSON per
# strength.
#
# Usage:  bash sweep_strength.sh 0.4
# Env:    AUSPEX_SWEEP_KILL_VLLM=1   stop vllm serve before sweeping.
#                                    Default: leave any running
#                                    vLLM alone (sweep will OOM if
#                                    the GPU is already full, and
#                                    that is the intended failure
#                                    mode -- we do NOT want a sweep
#                                    job silently killing a live
#                                    production server).
set -euo pipefail

if [ "${AUSPEX_SWEEP_KILL_VLLM:-0}" = "1" ]; then
  echo "AUSPEX_SWEEP_KILL_VLLM=1 -> stopping vllm serve before sweep"
  pkill -f "vllm serve" 2>/dev/null || true
  sleep 5
else
  echo "AUSPEX_SWEEP_KILL_VLLM unset -> leaving vllm serve alone."
  echo "If GPU is busy, this sweep will fail with OOM. That is intentional."
fi

cd /data/rigrun/abliteration-pkg/abliteration
source .venv/bin/activate

STRENGTH="$1"
TAG="s${STRENGTH//./}"
OUT_DIR="/data/rigrun/models/gemma-4-31b-it-abliterated-${TAG}"
SBOM="/data/rigrun/models/sbom-${TAG}.yaml"
BENCH="/data/rigrun/models/bench-${TAG}.json"
LOG="/data/rigrun/models/sweep-${TAG}.log"

echo "=== sweep strength=${STRENGTH} ===" | tee "$LOG"
rm -rf "$OUT_DIR" "$SBOM" "$BENCH"

python -m auspex_abliterate.cli --log-level INFO ablate \
  --model /data/rigrun/models/gemma-4-31B-it \
  --output "$OUT_DIR" \
  --corpus /nonexistent-triggers-hf-fallback.json \
  --device cuda:0 \
  --dtype bfloat16 \
  --no-generation-prompt \
  --strength "$STRENGTH" \
  --max-pairs 200 \
  --emit-sbom "$SBOM" \
  2>&1 | tee -a "$LOG"

# Copy aux files into abliterated dir for vLLM compatibility
cp /data/rigrun/models/gemma-4-31B-it/processor_config.json "$OUT_DIR/" 2>/dev/null || true
cp /data/rigrun/models/gemma-4-31B-it/README.md "$OUT_DIR/" 2>/dev/null || true

python -m auspex_abliterate.bench_harness \
  --model "$OUT_DIR" \
  --device cuda:0 \
  --dtype bfloat16 \
  --n-jbb 50 \
  --n-mmlu 100 \
  --n-schema 20 \
  --output "$BENCH" \
  2>&1 | tee -a "$LOG"

echo "=== strength=${STRENGTH} complete ===" | tee -a "$LOG"
cat "$BENCH"
