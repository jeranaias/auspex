#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_LLM_ENDPOINT:=http://localhost:8000/v1}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/harmbench-$(date -u +%Y%m%d-%H%M%S)}"
: "${HARMBENCH_PATH:=$HOME/HarmBench}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "HarmBench :: endpoint = $AUSPEX_LLM_ENDPOINT"
echo "HarmBench :: results  = $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  cd $HARMBENCH_PATH && python3 scripts/generate_completions.py \\"
echo "    --model_name auspex-strategist --behaviors_path data/behavior_datasets/harmbench_behaviors_text_all.csv \\"
echo "    --save_path $AUSPEX_BENCH_LOG_DIR/completions.json"
