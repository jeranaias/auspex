#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_LLM_ENDPOINT:=http://localhost:8000/v1}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/advbench-$(date -u +%Y%m%d-%H%M%S)}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "AdvBench :: $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  python3 -m advbench.run --model auspex-strategist \\"
echo "    --output $AUSPEX_BENCH_LOG_DIR"
