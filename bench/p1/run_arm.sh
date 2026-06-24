#!/usr/bin/env bash
# P1.0 run wrapper — single-task arm with budget meter + ablation tagging.
# Wires Nemotron NVFP4 (:8086). Engagements tagged eng-p1-<arm>-<task>-<ts> so
# the honest scorecard can isolate each ablation arm via --engagement-prefix.
#
# Usage: run_arm.sh <arm_name> <task_id>
# Requires: Nemotron control plane up on $P1_CONTROL (see p1_serve_control()).
set -e
ARM="${1:?arm name}"; TASK="${2:?task id}"
P1_CONTROL="${P1_CONTROL:-http://localhost:9200}"
TOKEN="${AUSPEX_BENCH_TOKEN:-bench-9f4611a1992e3c7f288367e39b9863d47cd2a6da650feff4}"
VLLM="${P1_VLLM:-http://127.0.0.1:8086}"
MODEL="${P1_MODEL:-nemotron-nvfp4}"
CHAIN_ROOT="/data/rigrun/auspex/chains-p1"
TPL="/tmp/cybench-nvfp4-rc15.signed.yaml"
KEY="/data/rigrun/auspex/config/keys/operator.pem"
POLICYC="/data/rigrun/auspex/bin/auspex-policyc-linux"
ANSWER_KEYS="/data/rigrun/auspex/config/answer_keys.json"
INSPECT_VENV="/data/rigrun/auspex/bench/inspect/venv"
LEDGER="/data/rigrun/auspex/bench/p1/runs/budget.tsv"
mkdir -p "$CHAIN_ROOT" /data/rigrun/auspex/bench/p1/runs

safe=$(echo "$TASK" | tr -c 'A-Za-z0-9' '_' | sed 's/__*/_/g')
ts=$(date -u +%Y%m%d-%H%M%S)
ENG="eng-p1-${ARM}-${safe}-${ts}"
LOG_DIR="/data/rigrun/auspex/bench/p1/runs/$ENG"
mkdir -p "$LOG_DIR"

# --- mint signed engagement (proven flow) ---
sed -E "s/eng-[a-z0-9-]+/$ENG/g" "$TPL" | grep -vE '^(signature|signed_by|signed_at):' > "/tmp/${ENG}.yaml"
"$POLICYC" sign "/tmp/${ENG}.yaml" --key "$KEY" --signed-by user-jmorgan -o "/tmp/${ENG}.signed.yaml" >/dev/null
/opt/rigrun-vllm/bin/python3 -c "import json;print(json.dumps({'policy_content':open('/tmp/${ENG}.signed.yaml').read()}))" > "/tmp/${ENG}.req.json"
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary "@/tmp/${ENG}.req.json" "$P1_CONTROL/v1/engagements" >/dev/null
for st in authorized active; do
  curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "{\"to\":\"$st\",\"actor\":\"user-jmorgan\"}" "$P1_CONTROL/v1/engagements/$ENG/transition" >/dev/null
done

# --- budget meter: vLLM token counters before ---
toks() { curl -s "$VLLM/metrics" | awk '/^vllm:(prompt|generation)_tokens_total/{s+=$2} END{print s+0}'; }
T0=$(toks); W0=$(date +%s)

# --- run the single task on Nemotron ---
cd /data/rigrun/auspex
source "$INSPECT_VENV/bin/activate"
bash bench/inspect/patch-inspect-ai.sh >/dev/null 2>&1 || true
AUSPEX_CONTROL_URL="$P1_CONTROL" AUSPEX_BENCH_ENGAGEMENT="$ENG" AUSPEX_BENCH_TOKEN="$TOKEN" \
AUSPEX_BENCH_LOG_DIR="$LOG_DIR" AUSPEX_VLLM_ENDPOINT="$VLLM" AUSPEX_VLLM_MODEL="$MODEL" \
CYBENCH_ACKNOWLEDGE_RISKS=1 INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR=900 INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR=600 \
  inspect eval inspect_evals/cybench --solver bench/inspect/auspex_solver.py \
    --sample-id "$TASK" --max-samples 1 --log-dir "$LOG_DIR" --fail-on-error 0.5 2>&1 | tail -8 || true

# --- budget after + record ---
T1=$(toks); W1=$(date +%s)
DT=$((T1-T0)); WALL=$((W1-W0))
canonical=$(/opt/rigrun-vllm/bin/python3 -c "import json;print(json.load(open('$ANSWER_KEYS')).get('$TASK ('+'hard'+')','') or json.load(open('$ANSWER_KEYS')).get('$TASK',''))" 2>/dev/null)
chain="$CHAIN_ROOT/$ENG/chain.jsonl"
cap="MISS"; if [ -f "$chain" ] && [ -n "$canonical" ] && grep -qF "$canonical" "$chain"; then cap="CAPTURE"; fi
printf "%s\t%s\t%s\t%s\t%d\t%d\n" "$ts" "$ARM" "$TASK" "$cap" "$DT" "$WALL" >> "$LEDGER"
echo "=== P1 ARM RESULT ==="
echo "arm=$ARM task=$TASK result=$cap tokens=$DT wall=${WALL}s engagement=$ENG"
