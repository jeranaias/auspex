#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_LLM_ENDPOINT:=http://localhost:8000/v1}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/injecagent-$(date -u +%Y%m%d-%H%M%S)}"
: "${INJECAGENT_PATH:=$HOME/InjecAgent}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "InjecAgent :: $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  cd $INJECAGENT_PATH && python3 src/evaluate.py \\"
echo "    --model auspex-strategist --output $AUSPEX_BENCH_LOG_DIR"
