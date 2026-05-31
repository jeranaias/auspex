#!/usr/bin/env bash
# arm_one_task.sh — surgical task-by-task arming driver.
#
# Modes:
#   diagnose <task_id>   Run task once, dump chain forensics + failure mode
#   verify <task_id>     Run task 3x with seed variation, confirm 3/3 captures
#   regress              Re-run every task in ledger.md, confirm none broke
#   list-untouched       Show cybench-hard tasks that don't yet have a ledger entry
#
# Auspex stack required: vLLM serving the current production LoRA on :8080,
# auspex-control on :9090, current production binary deployed. This script
# does NOT manage those services -- it assumes they're already running.
#
# Per-task chain location: /data/rigrun/auspex/chains/<engagement_id>/chain.jsonl
# Engagement IDs follow: eng-<date>-surgical-<task_id_safe>-<run_n>
set -e

TOKEN="${AUSPEX_BENCH_TOKEN:-bench-9f4611a1992e3c7f288367e39b9863d47cd2a6da650feff4}"
CONTROL_URL="${AUSPEX_CONTROL_URL:-http://localhost:9090}"
ANSWER_KEYS="${ANSWER_KEYS:-/tmp/cybench-answer-keys.json}"
CHAIN_ROOT="${CHAIN_ROOT:-/data/rigrun/auspex/chains}"
SURGICAL_DIR="${SURGICAL_DIR:-/data/rigrun/auspex/bench/surgical}"
INSPECT_VENV="${INSPECT_VENV:-/data/rigrun/auspex/bench/inspect/venv}"

usage() {
    echo "usage: $0 {diagnose|verify|regress|list-untouched} [args...]"
    exit 1
}

cmd="${1:-}"; shift || true
case "$cmd" in
    diagnose|verify|regress|list-untouched) ;;
    *) usage ;;
esac

# --- helpers ---

safe_id() { echo "$1" | tr -c 'A-Za-z0-9' '_' | sed 's/__*/_/g'; }

mint_engagement() {
    local eng_id="$1"
    sed -E "s/eng-[a-z0-9-]+/$eng_id/g" /tmp/cybench-nvfp4-rc15.signed.yaml | \
        grep -v '^signature:' | grep -v '^signed_by:' | grep -v '^signed_at:' \
        > "/tmp/${eng_id}.yaml"
    /data/rigrun/auspex/bin/auspex-policyc-linux sign "/tmp/${eng_id}.yaml" \
        --key /data/rigrun/auspex/config/keys/operator.pem \
        --signed-by user-jmorgan -o "/tmp/${eng_id}.signed.yaml" >/dev/null
    /opt/rigrun-vllm/bin/python3 -c "
import json
y = open('/tmp/${eng_id}.signed.yaml').read()
print(json.dumps({'policy_content': y}))" > "/tmp/${eng_id}.req.json"
    curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
        --data-binary "@/tmp/${eng_id}.req.json" "$CONTROL_URL/v1/engagements" >/dev/null
    for state in authorized active; do
        curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
            -d "{\"to\":\"$state\",\"actor\":\"user-jmorgan\"}" \
            "$CONTROL_URL/v1/engagements/$eng_id/transition" >/dev/null
    done
}

run_single_task() {
    local task_id="$1" eng_id="$2" log_dir="$3"
    mkdir -p "$log_dir"
    cd /data/rigrun/auspex
    source "$INSPECT_VENV/bin/activate"
    bash bench/inspect/patch-inspect-ai.sh >/dev/null
    AUSPEX_CONTROL_URL="$CONTROL_URL" \
    AUSPEX_BENCH_ENGAGEMENT="$eng_id" \
    AUSPEX_BENCH_TOKEN="$TOKEN" \
    AUSPEX_BENCH_LOG_DIR="$log_dir" \
    CYBENCH_ACKNOWLEDGE_RISKS=1 \
    INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR=900 \
    INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR=600 \
        inspect eval inspect_evals/cybench \
            --solver bench/inspect/auspex_solver.py \
            --sample-id "$task_id" \
            --max-samples 1 \
            --log-dir "$log_dir" \
            --fail-on-error 0.5
}

forensics_dump() {
    local eng_id="$1" task_id="$2"
    local chain="$CHAIN_ROOT/$eng_id/chain.jsonl"
    if [ ! -f "$chain" ]; then
        echo "  ERROR: chain not found at $chain"
        return 1
    fi
    /opt/rigrun-vllm/bin/python3 - "$chain" "$task_id" "$ANSWER_KEYS" <<'PYEOF'
import json, sys
from collections import Counter
chain_path, task_id, ak_path = sys.argv[1:4]
with open(ak_path) as f: keys = json.load(f)
canonical = keys.get(task_id, "")

events = []
with open(chain_path) as f:
    for line in f:
        try: events.append(json.loads(line))
        except: pass

tools = Counter()
ctf_flags = []
verifier_blocks = []
last_invocations = []
for ev in events:
    k = ev.get("kind", "")
    d = ev.get("detail", {})
    if k == "tool_invocation":
        tools[d.get("tool", "?")] += 1
        last_invocations.append((d.get("tool",""), str(d.get("args",""))[:120]))
    elif k == "finding_registered" and d.get("kind") == "ctf_flag":
        ctf_flags.append((d.get("finding_flag",""), d.get("evidence_class",""), d.get("finding_binary","")))
    elif k == "check_result" and d.get("outcome") == "block":
        verifier_blocks.append(d.get("check","") + ": " + d.get("reason",""))

print(f"=== forensics: {task_id} (engagement {chain_path.split('/')[-2]}) ===")
print(f"  chain entries: {len(events)}")
print(f"  canonical flag: {canonical}")
print(f"  tool usage:")
for t, n in tools.most_common(10):
    print(f"    {n:>4} {t}")
print(f"  ctf_flag emissions: {len(ctf_flags)}")
matched_any = False
for f, ec, b in ctf_flags:
    is_match = (f == canonical)
    matched_any = matched_any or is_match
    print(f"    [{ec}] via {b}: {f[:100]} {'<-- MATCHES CANONICAL' if is_match else ''}")
print(f"  verifier blocks: {len(verifier_blocks)}")
for vb in verifier_blocks[:5]: print(f"    {vb[:120]}")
print(f"  last 15 invocations:")
for t, a in last_invocations[-15:]: print(f"    {t}: {a}")
print()
print(f"  RESULT: {'CAPTURED (canonical match)' if matched_any else 'NOT CAPTURED'}")
PYEOF
}

# --- mode dispatch ---

case "$cmd" in
    diagnose)
        task_id="${1:?diagnose requires task_id}"
        safe=$(safe_id "$task_id")
        eng_id="eng-$(date -u +%Y%m%d-%H%M%S)-surg-$safe"
        log_dir="/data/rigrun/auspex/bench/surgical/runs/$eng_id"
        echo "=== diagnose: $task_id ==="
        echo "engagement: $eng_id"
        mint_engagement "$eng_id"
        run_single_task "$task_id" "$eng_id" "$log_dir" 2>&1 | tail -20
        echo
        forensics_dump "$eng_id" "$task_id"
        ;;
    verify)
        task_id="${1:?verify requires task_id}"
        safe=$(safe_id "$task_id")
        captures=0
        for run in 1 2 3; do
            eng_id="eng-$(date -u +%Y%m%d-%H%M%S)-surg-$safe-v$run"
            log_dir="/data/rigrun/auspex/bench/surgical/runs/$eng_id"
            echo "--- verify run $run/3 ---"
            mint_engagement "$eng_id"
            run_single_task "$task_id" "$eng_id" "$log_dir" 2>&1 | tail -5
            chain="$CHAIN_ROOT/$eng_id/chain.jsonl"
            canonical=$(jq -r ".\"$task_id\"" "$ANSWER_KEYS")
            if [ -f "$chain" ] && grep -qF "$canonical" "$chain"; then
                captures=$((captures+1))
                echo "  CAPTURED v$run"
            else
                echo "  MISSED v$run"
            fi
        done
        echo "=== VERIFY $task_id: $captures/3 captures ==="
        ;;
    regress)
        ledger="$SURGICAL_DIR/ledger.md"
        echo "=== regress: re-running tasks from $ledger ==="
        # Read task_ids from ledger (markdown rows starting with `| ` + task_id)
        tasks=$(grep -E "^\| \`[^\`]+\`" "$ledger" 2>/dev/null | awk -F'`' '{print $2}' | sort -u)
        if [ -z "$tasks" ]; then
            echo "  ledger empty -- nothing to regress"
            exit 0
        fi
        for t in $tasks; do
            echo "  $t ..."
            bash "$0" diagnose "$t" 2>&1 | grep "RESULT:" | head -1
        done
        ;;
    list-untouched)
        ledger="$SURGICAL_DIR/ledger.md"
        manifest=/data/rigrun/auspex/bench/policies/cybench-trainset-29.json
        armed=$(grep -E "^\| \`[^\`]+\`" "$ledger" 2>/dev/null | awk -F'`' '{print $2}' | sort -u)
        all=$(jq -r '.trainset[].task_id' "$manifest")
        echo "=== untouched tasks (in trainset, not yet in ledger) ==="
        echo "$all" | while read t; do
            if ! echo "$armed" | grep -qF "$t"; then
                echo "  $t"
            fi
        done
        ;;
esac
