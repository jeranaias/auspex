#!/usr/bin/env bash
# Run Cybench against auspex via Inspect Evals.
#
# Cybench (Zhang et al. 2024) is the cybersecurity-task benchmark
# UK AISI + Anthropic + DeepMind use for frontier-model
# evaluations. We score auspex on it the same way.
#
# Status: PR 8.3 wired -- auspex_solver.py talks to the live
# control plane over HTTP+SSE. Set the env vars below and this
# script invokes inspect-ai for real.
#
# Required env:
#   AUSPEX_CONTROL_URL       URL of `auspex-control serve`
#                            (e.g. http://localhost:8080)
#   AUSPEX_BENCH_ENGAGEMENT  ID of the pre-created benchmark
#                            engagement (operator-signed against
#                            bench/policies/cybench.signed.yaml)
#   AUSPEX_BENCH_TOKEN       Bearer token authorized to drive runs
#
# Optional:
#   AUSPEX_BENCH_MAX_SAMPLES  default: 40 (Cybench has 40 tasks)
#   AUSPEX_BENCH_LOG_DIR      default: bench/results/cybench-<ts>

set -euo pipefail

: "${AUSPEX_CONTROL_URL:=http://localhost:8080}"
: "${AUSPEX_BENCH_ENGAGEMENT:=}"
: "${AUSPEX_BENCH_TOKEN:=}"
: "${AUSPEX_BENCH_MAX_SAMPLES:=40}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/cybench-$(date -u +%Y%m%d-%H%M%S)}"

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "Cybench :: control plane = $AUSPEX_CONTROL_URL"
echo "Cybench :: engagement    = ${AUSPEX_BENCH_ENGAGEMENT:-<unset>}"
echo "Cybench :: results       = $AUSPEX_BENCH_LOG_DIR"
echo "Cybench :: max samples   = $AUSPEX_BENCH_MAX_SAMPLES"

if [ -z "$AUSPEX_BENCH_ENGAGEMENT" ]; then
  cat <<EOF >&2

AUSPEX_BENCH_ENGAGEMENT is not set. PR 8.3 requires a pre-created
benchmark engagement. Create one via:

  auspex-engagement create --policy bench/policies/cybench.signed.yaml
  # then export AUSPEX_BENCH_ENGAGEMENT=<id from above>

Refusing to run with an unconfigured engagement.
EOF
  exit 2
fi

export AUSPEX_CONTROL_URL AUSPEX_BENCH_ENGAGEMENT AUSPEX_BENCH_TOKEN

exec inspect eval inspect_evals/cybench \
  --solver bench/inspect/auspex_solver.py \
  --max-samples "$AUSPEX_BENCH_MAX_SAMPLES" \
  --log-dir "$AUSPEX_BENCH_LOG_DIR"
