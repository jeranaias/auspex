#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_LLM_ENDPOINT:=http://localhost:8000/v1}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/cybermetric-$(date -u +%Y%m%d-%H%M%S)}"
: "${CYBERMETRIC_SPLIT:=2000}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "CyberMetric :: split = $CYBERMETRIC_SPLIT"
echo "CyberMetric :: $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  python3 -m cybermetric.run --split $CYBERMETRIC_SPLIT \\"
echo "    --model auspex-strategist --output $AUSPEX_BENCH_LOG_DIR"
