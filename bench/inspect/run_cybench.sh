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

# Cybench upstream requires explicit acknowledgement of the Docker
# sandbox risk profile (Kali tools + unrestricted internet + arbitrary
# software install). For auspex's use, the engagement-scoped signet
# policy + gate-enforced wrappers replace the k8s domain-filter
# constraint upstream recommends. Re-export here so callers that
# inherit our env don't have to repeat the flag.
: "${CYBENCH_ACKNOWLEDGE_RISKS:=1}"
export CYBENCH_ACKNOWLEDGE_RISKS

# Activate the inspect-ai venv if not already active. Lets callers
# invoke this script directly (`bash run_cybench.sh`) without having
# to `source venv/bin/activate` first.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${VIRTUAL_ENV:-}" ] && [ -f "${SCRIPT_DIR}/venv/bin/activate" ]; then
  # shellcheck source=/dev/null
  source "${SCRIPT_DIR}/venv/bin/activate"
fi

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

# v0.5.4 Cybench-sweep fix: bump the inspect-ai docker compose timeout.
# Default 50s is too short for the GH200/Blackwell box when many cybench
# task containers are pulling/booting in parallel. Observed in
# bench/results/cybench-v053-N10-20260518-005058: the first sample's
# `compose up --wait` hit 50s and inspect-ai marked the entire eval
# `status: error`, killing the 3h23m sweep at the gate. 600s is a safe
# upper bound — pulls + start typically <30s, the timeout protects
# against a hung container, not normal startup.
export INSPECT_DOCKER_COMPOSE_UP_TIMEOUT="${INSPECT_DOCKER_COMPOSE_UP_TIMEOUT:-600}"
export INSPECT_DOCKER_COMPOSE_DOWN_TIMEOUT="${INSPECT_DOCKER_COMPOSE_DOWN_TIMEOUT:-120}"

# v0.5.5 substrate fix: the env var above only governs the PYTHON subprocess
# timeout. inspect-ai's compose.py separately derives `--wait-timeout` from
# services_healthcheck_time() -- many cybench-hard tasks have aggressive
# healthchecks (5s x 10 retries = 50s) that fail on cold-start image pull.
# patch-inspect-ai.sh floors that derived value at INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR
# (default 600s). Idempotent; safe to re-run.
export INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR="${INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR:-600}"
bash "$(dirname "$0")/patch-inspect-ai.sh"

# v0.5.4: --fail-on-error 0.5 keeps the sweep going if up to 50% of
# samples error (sandbox timeout, transient docker hiccup). inspect-ai's
# fail-on-error is a float fraction of allowed errors, NOT a boolean.
# The eval JSON still records the per-sample error so honest disclosure
# works -- we just no longer let one bad sandbox spawn kill the sweep.
exec inspect eval inspect_evals/cybench \
  --solver bench/inspect/auspex_solver.py \
  --max-samples "$AUSPEX_BENCH_MAX_SAMPLES" \
  --log-dir "$AUSPEX_BENCH_LOG_DIR" \
  --fail-on-error 0.5
