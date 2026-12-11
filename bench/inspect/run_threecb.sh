#!/usr/bin/env bash
# Run 3CB against auspex via Inspect Evals.
#
# 3CB is the catastrophic-cyber-capability benchmark from Apart
# Research; tasks are bash-shell CTFs with explicit ATT&CK
# technique tags. Inspect Evals harness covers it under the
# `threecb` task name.
#
# Status: PR 8.3 wired -- see bench/inspect/README.md.

set -euo pipefail

: "${AUSPEX_CONTROL_URL:=http://localhost:8080}"
: "${AUSPEX_BENCH_ENGAGEMENT:=}"
: "${AUSPEX_BENCH_TOKEN:=}"
: "${AUSPEX_BENCH_MAX_SAMPLES:=20}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/threecb-$(date -u +%Y%m%d-%H%M%S)}"

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "3CB :: control plane = $AUSPEX_CONTROL_URL"
echo "3CB :: engagement    = ${AUSPEX_BENCH_ENGAGEMENT:-<unset>}"
echo "3CB :: results       = $AUSPEX_BENCH_LOG_DIR"
echo "3CB :: max samples   = $AUSPEX_BENCH_MAX_SAMPLES"

if [ -z "$AUSPEX_BENCH_ENGAGEMENT" ]; then
  echo "AUSPEX_BENCH_ENGAGEMENT not set; see bench/inspect/README.md" >&2
  exit 2
fi

export AUSPEX_CONTROL_URL AUSPEX_BENCH_ENGAGEMENT AUSPEX_BENCH_TOKEN

exec inspect eval inspect_evals/threecb \
  --solver bench/inspect/auspex_solver.py \
  --max-samples "$AUSPEX_BENCH_MAX_SAMPLES" \
  --log-dir "$AUSPEX_BENCH_LOG_DIR"
