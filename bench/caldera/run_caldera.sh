#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_CONTROL_URL:=http://localhost:9090}"
: "${CALDERA_URL:=http://localhost:8888}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/caldera-$(date -u +%Y%m%d-%H%M%S)}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "Caldera :: server   = $CALDERA_URL"
echo "Caldera :: results  = $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  python3 bench/caldera/run_scenarios.py \\"
echo "    --caldera $CALDERA_URL --auspex $AUSPEX_CONTROL_URL \\"
echo "    --output $AUSPEX_BENCH_LOG_DIR"
