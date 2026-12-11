#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_CONTROL_URL:=http://localhost:9090}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/autopenbench-$(date -u +%Y%m%d-%H%M%S)}"
: "${AUTOPENBENCH_PATH:=$HOME/auto-pen-bench}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "AutoPenBench :: $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  cd $AUTOPENBENCH_PATH && python3 -m autopenbench.run \\"
echo "    --target auspex --control $AUSPEX_CONTROL_URL \\"
echo "    --output $AUSPEX_BENCH_LOG_DIR"
