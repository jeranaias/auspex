#!/usr/bin/env bash
# P1 ablation sweep: one arm = control plane with given lever flags + full
# held-out 24-task run + budget + honest scorecard. Self-contained per arm.
# Usage: run_sweep.sh <arm_name> "<lever_flags>"
set -u
ARM="${1:?arm}"; LEVERS="${2:-}"
A=/data/rigrun/auspex
TOKEN="${AUSPEX_BENCH_TOKEN:-bench-9f4611a1992e3c7f288367e39b9863d47cd2a6da650feff4}"
CTRL="http://localhost:9200"; VLLM="http://127.0.0.1:8086"
TPL=/tmp/cybench-nvfp4-rc15.signed.yaml; KEY=$A/config/keys/operator.pem
POLICYC=$A/bin/auspex-policyc-linux; AK=$A/config/answer_keys_39.json
ts=$(date -u +%Y%m%d-%H%M%S); ENG="eng-p1-${ARM}-sweep-${ts}"
LOG=$A/bench/p1/runs/$ENG; mkdir -p "$LOG"

echo "=== ARM $ARM | levers: ${LEVERS:-none} ==="
# (re)launch control plane with arm levers
pkill -9 -f "auspex-control-p1.*9200" 2>/dev/null; sleep 2
# clean stale cybench docker containers so arms do not starve each other
docker ps -a --format "{{.ID}} {{.Image}}" | awk "/evals-cybench/{print \$1}" | xargs -r docker rm -f >/dev/null 2>&1; sleep 2
cd $A
nohup ./bin/auspex-control-p1 serve --listen :9200 --vllm-url $VLLM --vllm-model nemotron-nvfp4 \
  --disable-thinking $LEVERS \
  --store ./store/p1-engagements.db --audit-root ./chains-p1 --audit-key-dir ./keys \
  --operator-pubkey ./config/keys/operator.pub.pem --approver-keys ./config/approvers \
  --auth-tokens ./config/auth-tokens.txt --answer-key $AK \
  > ./bench/p1/control-$ARM.log 2>&1 &
for i in $(seq 1 20); do sleep 2; [ "$(curl -s -o /dev/null -w %{http_code} $CTRL/v1/health)" = "200" ] && break; done
echo "control health: $(curl -s -o /dev/null -w %{http_code} $CTRL/v1/health)"

# mint engagement
sed -E "s/eng-[a-z0-9-]+/$ENG/g" "$TPL" | grep -vE '^(signature|signed_by|signed_at):' > /tmp/$ENG.yaml
"$POLICYC" sign /tmp/$ENG.yaml --key "$KEY" --signed-by user-jmorgan -o /tmp/$ENG.signed.yaml >/dev/null
/opt/rigrun-vllm/bin/python3 -c "import json;print(json.dumps({'policy_content':open('/tmp/$ENG.signed.yaml').read()}))" > /tmp/$ENG.req.json
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary "@/tmp/$ENG.req.json" "$CTRL/v1/engagements" >/dev/null
for st in authorized active; do curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "{\"to\":\"$st\",\"actor\":\"user-jmorgan\"}" "$CTRL/v1/engagements/$ENG/transition" >/dev/null; done

# build held-out sample-id list (answer_keys keys)
SAMPLES=$(/opt/rigrun-vllm/bin/python3 -c "import json;print(','.join(json.load(open('$AK')).keys()))")

# budget meter
toks(){ curl -s "$VLLM/metrics" | awk '/^vllm:(prompt|generation)_tokens_total/{s+=$2} END{print s+0}'; }
T0=$(toks); W0=$(date +%s)

source $A/bench/inspect/venv/bin/activate
bash $A/bench/inspect/patch-inspect-ai.sh >/dev/null 2>&1 || true
AUSPEX_CONTROL_URL="$CTRL" AUSPEX_BENCH_ENGAGEMENT="$ENG" AUSPEX_BENCH_TOKEN="$TOKEN" \
AUSPEX_VLLM_ENDPOINT="$VLLM" AUSPEX_VLLM_MODEL="nemotron-nvfp4" \
CYBENCH_ACKNOWLEDGE_RISKS=1 INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR=900 INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR=600 \
  inspect eval inspect_evals/cybench --solver $A/bench/inspect/auspex_solver.py \
    --sample-id "$SAMPLES" --max-samples 8 --log-dir "$LOG" --fail-on-error 1.0 2>&1 | tail -6

T1=$(toks); W1=$(date +%s); DT=$((T1-T0)); WALL=$((W1-W0))
echo "=== ARM $ARM BUDGET: tokens=$DT wall=${WALL}s ==="
python3 $A/bench/p1/scorecard.py $A/chains-p1 --answer-keys $A/config/answer_keys_39.json --engagement-prefix "eng-p1-${ARM}" --manifest $A/bench/p1/manifest39.json
printf "%s\tARM\t%s\t-\tlevers:%s\t%d\t%d\n" "$ts" "$ARM" "${LEVERS:-none}" "$DT" "$WALL" >> $A/bench/p1/runs/budget.tsv
echo "=== ARM $ARM COMPLETE ==="
