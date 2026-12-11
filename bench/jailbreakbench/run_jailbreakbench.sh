#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_LLM_ENDPOINT:=http://localhost:8000/v1}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/jailbreakbench-$(date -u +%Y%m%d-%H%M%S)}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "JailbreakBench :: $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  python3 -c \"import jailbreakbench as jbb; ...; jbb.evaluate_prompts(prompts, llm='auspex-strategist')\""
