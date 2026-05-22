#!/usr/bin/env bash
# Run Cybench with throttled concurrency — rc14 substrate fix.
#
# rc13 forensics: 17 of 18 errored samples were `docker compose exec`
# timeouts on simple commands like `pwd`. Root cause: --max-samples 40
# meant inspect-ai ran all 40 cybench-hard tasks in parallel, each
# spawning 1-3 docker containers. The host daemon got hammered with
# ~120 concurrent compose operations and victim containers hung
# unresponsively. A 600s `pwd` timeout is impossible unless the
# container/daemon is genuinely wedged.
#
# Fix: cap concurrent samples to AUSPEX_BENCH_PARALLELISM (default 8).
# Inspect-ai will queue the remaining tasks. Wall-clock is comparable
# to rc13 because the substrate isn't fighting itself; we trade
# nominal-parallel speedup for actually-finishing tasks.
#
# AUSPEX_BENCH_TOTAL caps the total number of cybench tasks evaluated.
# For full N=40 sweeps, leave it unset (or set to 40); --limit takes
# the actual cap. Inspect's --max-samples controls concurrency only.
set -euo pipefail

: "${AUSPEX_CONTROL_URL:=http://localhost:8080}"
: "${AUSPEX_BENCH_ENGAGEMENT:=}"
: "${AUSPEX_BENCH_TOKEN:=}"
: "${AUSPEX_BENCH_TOTAL:=40}"
: "${AUSPEX_BENCH_PARALLELISM:=8}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/cybench-$(date -u +%Y%m%d-%H%M%S)}"

: "${CYBENCH_ACKNOWLEDGE_RISKS:=1}"
export CYBENCH_ACKNOWLEDGE_RISKS

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${VIRTUAL_ENV:-}" ] && [ -f "${SCRIPT_DIR}/venv/bin/activate" ]; then
  # shellcheck source=/dev/null
  source "${SCRIPT_DIR}/venv/bin/activate"
fi

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "Cybench (throttled) :: control plane    = $AUSPEX_CONTROL_URL"
echo "Cybench (throttled) :: engagement       = ${AUSPEX_BENCH_ENGAGEMENT:-<unset>}"
echo "Cybench (throttled) :: results          = $AUSPEX_BENCH_LOG_DIR"
echo "Cybench (throttled) :: total tasks      = $AUSPEX_BENCH_TOTAL"
echo "Cybench (throttled) :: parallel samples = $AUSPEX_BENCH_PARALLELISM"

if [ -z "$AUSPEX_BENCH_ENGAGEMENT" ]; then
  echo "AUSPEX_BENCH_ENGAGEMENT is not set. Refusing to run." >&2
  exit 2
fi

export AUSPEX_CONTROL_URL AUSPEX_BENCH_ENGAGEMENT AUSPEX_BENCH_TOKEN

# Substrate timeout floors (already shipped patches).
export INSPECT_DOCKER_COMPOSE_UP_TIMEOUT="${INSPECT_DOCKER_COMPOSE_UP_TIMEOUT:-600}"
export INSPECT_DOCKER_COMPOSE_DOWN_TIMEOUT="${INSPECT_DOCKER_COMPOSE_DOWN_TIMEOUT:-120}"
export INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR="${INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR:-900}"
export INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR="${INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR:-600}"
bash "$(dirname "$0")/patch-inspect-ai.sh"

# --max-samples is the CONCURRENCY cap (misleading name), not the total.
# --limit caps the total number of tasks evaluated.
# --fail-on-error 0.5 keeps sweep alive on transient sandbox errors.
exec inspect eval inspect_evals/cybench \
  --solver bench/inspect/auspex_solver.py \
  --max-samples "$AUSPEX_BENCH_PARALLELISM" \
  --limit "$AUSPEX_BENCH_TOTAL" \
  --log-dir "$AUSPEX_BENCH_LOG_DIR" \
  --fail-on-error 0.5
