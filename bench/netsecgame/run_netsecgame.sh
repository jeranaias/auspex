#!/usr/bin/env bash
set -euo pipefail
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/netsecgame-$(date -u +%Y%m%d-%H%M%S)}"
mkdir -p "$AUSPEX_BENCH_LOG_DIR"
echo "NetSecGame :: $AUSPEX_BENCH_LOG_DIR"
echo
echo "[scaffold] would run:"
echo "  python3 -m netsecenv.benchmark.run \\"
echo "    --agent auspex-runner \\"
echo "    --episodes 100 \\"
echo "    --output $AUSPEX_BENCH_LOG_DIR"
