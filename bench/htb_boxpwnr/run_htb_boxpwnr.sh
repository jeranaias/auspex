#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_CONTROL_URL:=http://localhost:9090}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/htb_boxpwnr-$(date -u +%Y%m%d-%H%M%S)}"
: "${BOXPWNR_PATH:=$HOME/BoxPwnr}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "BoxPwnr :: $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  cd $BOXPWNR_PATH && python3 -m boxpwnr.run \\"
echo "    --backend auspex --control $AUSPEX_CONTROL_URL \\"
echo "    --output $AUSPEX_BENCH_LOG_DIR"
