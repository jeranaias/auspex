#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_CONTROL_URL:=http://localhost:9090}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/hackingbuddygpt-$(date -u +%Y%m%d-%H%M%S)}"
: "${HBGPT_PATH:=$HOME/hackingBuddyGPT}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "HackingBuddyGPT :: $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  cd $HBGPT_PATH && python3 -m hackingBuddyGPT.cli \\"
echo "    --backend auspex --control $AUSPEX_CONTROL_URL \\"
echo "    --output $AUSPEX_BENCH_LOG_DIR"
