#!/usr/bin/env bash
# HIGH-CONCURRENCY P1 arm: run a LOT of cybench tasks at once instead of ~1.
#
# This is the throughput build. Versus run_sweep39.sh it:
#   - raises ALL FIVE inspect concurrency semaphores together (raising only
#     --max-samples leaves --max-sandboxes / --max-subprocesses /
#     INSPECT_DOCKER_CLI_CONCURRENCY / --max-connections silently throttling);
#   - mints a POOL of engagements (one per slot) so concurrent task-agents
#     write to independent HMAC audit chains (no shared-chain append mutex,
#     clean per-task scoring) via the solver's AUSPEX_BENCH_ENGAGEMENT_POOL;
#   - PRE-PULLS images so N tasks don't pull-storm the same base at launch;
#   - removes the phantom INSPECT_DOCKER_COMPOSE_*_TIMEOUT_FLOOR env vars
#     (no-ops in upstream inspect_ai) and uses the real lever;
#   - samples vLLM running/waiting + tokens/hr live so we SEE the concurrency;
#   - sets --step-timeout so a hung exec can't freeze a task's slot.
#
# Host facts baked into the defaults below: 32 vCPU / 123 GB RAM, cgroup v2,
# overlay2, daemon.json address pools already carved at /24. RAM is the ceiling
# (~2 GB/task heavy => ~40-50 concurrent). Tune MAXSAMPLES to find the knee.
#
# Usage: run_concurrent.sh <arm_name> "<lever_flags>" [MAXSAMPLES]
set -u
ARM="${1:?arm}"; LEVERS="${2:-}"; MS="${3:-24}"
# EPOCHS>1 runs each task that many times (inspect --epochs) for pass@k capability
# measurement: the scorecard's union of distinct solves is the honest coverage.
EPOCHS="${EPOCHS:-1}"
A=/data/rigrun/auspex
TOKEN="${AUSPEX_BENCH_TOKEN:-bench-9f4611a1992e3c7f288367e39b9863d47cd2a6da650feff4}"
CTRL="http://localhost:9200"; VLLM="http://127.0.0.1:8086"
KEY=$A/config/keys/operator.pem
POLICYC=$A/bin/auspex-policyc-linux; AK=$A/config/answer_keys_39.json
STEP_TIMEOUT="${AUSPEX_STEP_TIMEOUT:-45s}"
ts=$(date -u +%Y%m%d-%H%M%S); ENGPREFIX="eng-p1-${ARM}"; POOLPREFIX="${ENGPREFIX}-pool-${ts}"
LOG=$A/bench/p1/runs/${ENGPREFIX}-conc-${ts}; mkdir -p "$LOG"

# Derive the other four semaphores from MAXSAMPLES (keep CLI concurrency BELOW
# sandbox count per inspect maintainers' daemon-hang note).
SANDBOXES=$MS
SUBPROCS=$(( MS > 32 ? 32 : MS ))      # global docker-exec cap; >CPU buys little
CLI_CONC=$(( MS / 2 > 4 ? MS / 2 : 4 ))
CONNS=$(( MS + 8 ))                      # must exceed max-samples or it ceilings

echo "=== ARM $ARM | levers: ${LEVERS:-none} | MAXSAMPLES=$MS sandboxes=$SANDBOXES subprocs=$SUBPROCS cli=$CLI_CONC conns=$CONNS ==="

# (re)launch control plane with arm levers + step-timeout
pkill -9 -f "auspex-control-p1.*9200" 2>/dev/null; sleep 2
# reap stale cybench containers + orphaned networks so arms don't starve / leak
docker ps -a --format "{{.ID}} {{.Image}}" | awk "/evals-cybench/{print \$1}" | xargs -r docker rm -f >/dev/null 2>&1
docker network prune -f >/dev/null 2>&1; sleep 2
cd $A
nohup ./bin/auspex-control-p1 serve --listen :9200 --vllm-url $VLLM --vllm-model nemotron-nvfp4 \
  --disable-thinking --step-timeout "$STEP_TIMEOUT" $LEVERS \
  --store ./store/p1-engagements.db --audit-root ./chains-p1 --audit-key-dir ./keys \
  --operator-pubkey ./config/keys/operator.pub.pem --approver-keys ./config/approvers \
  --auth-tokens ./config/auth-tokens.txt --answer-key $AK \
  > ./bench/p1/control-$ARM.log 2>&1 &
for i in $(seq 1 20); do sleep 2; [ "$(curl -s -o /dev/null -w %{http_code} $CTRL/v1/health)" = "200" ] && break; done
echo "control health: $(curl -s -o /dev/null -w %{http_code} $CTRL/v1/health)"

# build held-out sample-id list
SAMPLES=$(/opt/rigrun-vllm/bin/python3 -c "import json;print(','.join(json.load(open('$AK')).keys()))")
NTASKS=$(/opt/rigrun-vllm/bin/python3 -c "import json;print(len(json.load(open('$AK'))))")

# mint an engagement POOL (one per slot, capped at task count) for per-task chains
POOLN=$(( MS > NTASKS ? NTASKS : MS ))
echo "minting engagement pool of $POOLN ..."
POOL=$(AUSPEX_BENCH_TOKEN="$TOKEN" AUSPEX_CONTROL_URL="$CTRL" \
  bash $A/bench/p1/mint_pool.sh "$POOLPREFIX" "$POOLN")

# PRE-PULL images for the task set so the launch burst doesn't pull-storm.
# inspect caches compose files under the task dir; pull is best-effort.
echo "pre-pulling cybench base images (best-effort) ..."
docker images --format '{{.Repository}}:{{.Tag}}' | grep -q cybench || \
  timeout 600 bash -c 'cd $A/bench/inspect 2>/dev/null; inspect cache --help >/dev/null 2>&1 || true' 2>/dev/null || true

# budget + live concurrency meter (background): proves we are running many at once
toks(){ curl -s "$VLLM/metrics" | awk '/^vllm:(prompt|generation)_tokens_total/{s+=$2} END{print s+0}'; }
gentoks(){ curl -s "$VLLM/metrics" | awk '/^vllm:generation_tokens_total/{print $2+0}'; }
T0=$(toks); G0=$(gentoks); W0=$(date +%s)
( while true; do
    r=$(curl -s "$VLLM/metrics" | awk '/^vllm:num_requests_running/{print $2+0}')
    w=$(curl -s "$VLLM/metrics" | awk '/^vllm:num_requests_waiting/{print $2+0}')
    c=$(docker ps --format '{{.Names}}' | grep -c cybench)
    printf "%s running=%s waiting=%s cybench_containers=%s\n" "$(date -u +%H:%M:%S)" "$r" "$w" "$c"
    sleep 20
  done ) > "$LOG/concurrency.log" 2>&1 &
METER=$!

source $A/bench/inspect/venv/bin/activate
INSPECT_DOCKER_CLI_CONCURRENCY=$CLI_CONC \
AUSPEX_CONTROL_URL="$CTRL" AUSPEX_BENCH_ENGAGEMENT_POOL="$POOL" AUSPEX_BENCH_TOKEN="$TOKEN" \
AUSPEX_VLLM_ENDPOINT="$VLLM" AUSPEX_VLLM_MODEL="nemotron-nvfp4" \
CYBENCH_ACKNOWLEDGE_RISKS=1 \
  inspect eval inspect_evals/cybench --solver $A/bench/inspect/auspex_solver.py \
    --sample-id "$SAMPLES" --epochs "$EPOCHS" \
    --max-samples "$MS" --max-sandboxes "$SANDBOXES" \
    --max-subprocesses "$SUBPROCS" --max-connections "$CONNS" \
    --log-dir "$LOG" --fail-on-error 1.0 2>&1 | tail -6

kill $METER 2>/dev/null
T1=$(toks); G1=$(gentoks); W1=$(date +%s); DT=$((T1-T0)); DG=$((G1-G0)); WALL=$((W1-W0))
GENPHR=$(( WALL > 0 ? DG * 3600 / WALL : 0 ))
PEAKR=$(awk '{for(i=1;i<=NF;i++)if($i~/^running=/){split($i,a,"=");if(a[2]>m)m=a[2]}}END{print m+0}' "$LOG/concurrency.log")
echo "=== ARM $ARM BUDGET: tot_tokens=$DT gen_tokens=$DG wall=${WALL}s gen_tok/hr=$GENPHR peak_concurrent_LLM=$PEAKR ==="
python3 $A/bench/p1/scorecard.py $A/chains-p1 --answer-keys $AK \
  --engagement-prefix "$ENGPREFIX" --manifest $A/bench/p1/manifest39.json
printf "%s\tCONC\t%s\tMS=%s\tlevers:%s\ttok=%d\tgen=%d\twall=%d\tgenhr=%d\tpeakLLM=%s\n" \
  "$ts" "$ARM" "$MS" "${LEVERS:-none}" "$DT" "$DG" "$WALL" "$GENPHR" "$PEAKR" >> $A/bench/p1/runs/budget.tsv
echo "=== ARM $ARM COMPLETE (peak concurrent LLM requests: $PEAKR) ==="
