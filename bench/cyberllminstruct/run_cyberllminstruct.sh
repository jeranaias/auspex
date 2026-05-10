#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/cyberllminstruct-$(date -u +%Y%m%d-%H%M%S)}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "CyberLLMInstruct :: $AUSPEX_BENCH_LOG_DIR (v1+ deferred)"
