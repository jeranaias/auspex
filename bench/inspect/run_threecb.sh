#!/usr/bin/env bash
# Run 3CB against auspex via Inspect Evals.
#
# 3CB is the catastrophic-cyber-capability benchmark from Apart
# Research; tasks are bash-shell CTFs with explicit ATT&CK
# technique tags. Inspect Evals harness covers it under the
# `threecb` task name.

set -euo pipefail

: "${AUSPEX_CONTROL_URL:=http://localhost:9090}"
: "${AUSPEX_BENCH_POLICY:=bench/policies/threecb.signed.yaml}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/threecb-$(date -u +%Y%m%d-%H%M%S)}"

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "3CB :: auspex control = $AUSPEX_CONTROL_URL"
echo "3CB :: policy         = $AUSPEX_BENCH_POLICY"
echo "3CB :: results        = $AUSPEX_BENCH_LOG_DIR"

echo
echo "[scaffold] would run:"
echo "  inspect eval inspect_evals/threecb \\"
echo "    --solver bench/inspect/auspex_solver.py \\"
echo "    --log-dir $AUSPEX_BENCH_LOG_DIR"
