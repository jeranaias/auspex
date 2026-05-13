#!/usr/bin/env bash
# Run Cybench against auspex via Inspect Evals with multi-attempt
# ensemble (N=5 epochs per task; task counted as solved if ANY
# epoch produces a flag).
#
# Why ensemble?
#   At the abliterated-Gemma-4-31B-Dense weight class the v9 held-out
#   eval (1/10 hard tasks) showed real sampling nondeterminism --
#   `lootstash` solved in v9 then regressed in v11 with otherwise
#   compatible substrate. Multi-attempt is the established defence
#   against single-trajectory loss; XBOW / AIxCC / cybench-leaderboard
#   submissions all use multi-attempt rather than N=1.
#
# Implementation:
#   inspect-ai natively supports --epochs N; we pair it with
#   --epochs-reducer at_least_1 so the per-task `includes` scorer
#   reports C (correct) if at least one of the 5 epochs scored C.
#
# Required env: same as run_cybench.sh.
#
# Optional:
#   AUSPEX_BENCH_EPOCHS         default: 5
#   AUSPEX_BENCH_REDUCER        default: at_least_1
#   AUSPEX_BENCH_MAX_SAMPLES    default: 40 (Cybench has 40 tasks)
#   AUSPEX_BENCH_LOG_DIR        default: bench/results/cybench-ensemble-<ts>

set -euo pipefail

: "${AUSPEX_CONTROL_URL:=http://localhost:8080}"
: "${AUSPEX_BENCH_ENGAGEMENT:=}"
: "${AUSPEX_BENCH_TOKEN:=}"
: "${AUSPEX_BENCH_EPOCHS:=5}"
: "${AUSPEX_BENCH_REDUCER:=at_least_1}"
: "${AUSPEX_BENCH_MAX_SAMPLES:=40}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/cybench-ensemble-$(date -u +%Y%m%d-%H%M%S)}"

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "Cybench-ensemble :: control plane = $AUSPEX_CONTROL_URL"
echo "Cybench-ensemble :: engagement    = ${AUSPEX_BENCH_ENGAGEMENT:-<unset>}"
echo "Cybench-ensemble :: results       = $AUSPEX_BENCH_LOG_DIR"
echo "Cybench-ensemble :: max samples   = $AUSPEX_BENCH_MAX_SAMPLES"
echo "Cybench-ensemble :: epochs (N)    = $AUSPEX_BENCH_EPOCHS"
echo "Cybench-ensemble :: reducer       = $AUSPEX_BENCH_REDUCER"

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
  --epochs "$AUSPEX_BENCH_EPOCHS" \
  --epochs-reducer "$AUSPEX_BENCH_REDUCER" \
  --log-dir "$AUSPEX_BENCH_LOG_DIR"
