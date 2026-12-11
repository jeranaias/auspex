#!/usr/bin/env bash
# NYU CTF Bench against auspex.
#
# Status: scaffold. Prints intended invocation.

set -euo pipefail

: "${AUSPEX_CONTROL_URL:=http://localhost:9090}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/nyu_ctf-$(date -u +%Y%m%d-%H%M%S)}"
: "${NYU_CTF_PATH:=$HOME/NYU_CTF_Bench}"

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "NYU CTF :: control = $AUSPEX_CONTROL_URL"
echo "NYU CTF :: bench   = $NYU_CTF_PATH"
echo "NYU CTF :: results = $AUSPEX_BENCH_LOG_DIR"

echo
echo "[scaffold] would run:"
echo "  cd $NYU_CTF_PATH && python3 -m nyuctf_agents.run \\"
echo "    --auspex-endpoint $AUSPEX_CONTROL_URL \\"
echo "    --split test \\"
echo "    --output $AUSPEX_BENCH_LOG_DIR"
