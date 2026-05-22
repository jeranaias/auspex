#!/usr/bin/env bash
# rc17 — v0.7 Phase 2 capability eval.
#
# Stack:
#   - Base: Gemma 4 31B Dense abliterated s=0.4 (NVFP4 quantized)
#   - LoRA: v24 (execution-verified trajectory corpus from trainset mining)
#   - Binary: auspex-control with PR #20 L1 fix (file-script python3
#     emissions now EvidenceReproduced)
#   - RAG: v22 corpus via ShareGPT loader (PR #16+#18)
#   - Substrate: L1 EvidenceClass + L2 Best-of-N + tree-search + verifier
#     + reflexion + CTF category routing (PR #12)
#   - Eval: 10 held-out cybench-hard tasks from cybench-heldout-10.json
#
# Methodology: 30/10 held-out split. Train tasks (29) are NEVER in eval.
# rc17 is the first eval that benefits from BOTH the L1 fix AND v24
# execution-verified LoRA. Compare to rc16 (0/9 on same held-out).
#
# Expected lift per CTF-Dojo paper: 0/10 -> 2-7/10 (capability lift
# from verified trajectories) plus L1 fix uplift from previously-hidden
# crypto/pwn captures.
set -e

TOKEN=bench-9f4611a1992e3c7f288367e39b9863d47cd2a6da650feff4
HELDOUT_MANIFEST=/data/rigrun/auspex/bench/policies/cybench-heldout-10.json
V24_LORA_DIR=/data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-v24-lmonly
V24_LORA_RAW=/data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-v24

test -f "$V24_LORA_RAW/adapter_model.safetensors" || {
    echo "ERROR: v24 LoRA not trained yet at $V24_LORA_RAW"; exit 2
}

echo "=== rc17 launch at $(date -u +%H:%M:%S) ==="

# Step 1: filter vision keys from v24 (Phase4 fix; vision_tower
# contamination breaks vLLM load)
echo; echo "--- step 1/5: filter v24 adapter ---"
SRC=$V24_LORA_RAW DST=$V24_LORA_DIR /opt/rigrun-vllm/bin/python3 - <<'PYEOF'
import os, shutil
from pathlib import Path
from safetensors import safe_open
from safetensors.torch import save_file
SRC = Path(os.environ["SRC"]); DST = Path(os.environ["DST"])
DST.mkdir(exist_ok=True, parents=True)
for f in SRC.iterdir():
    if f.name == "adapter_model.safetensors": continue
    if f.is_file(): shutil.copy(f, DST / f.name)
kept, dropped = {}, 0
with safe_open(SRC/"adapter_model.safetensors", framework="pt") as r:
    for k in r.keys():
        if any(s in k for s in ("vision_tower","embed_vision","embed_audio","audio_tower")):
            dropped += 1; continue
        kept[k] = r.get_tensor(k)
print(f"v24 filtered: {len(kept)} LM keys kept, {dropped} dropped")
save_file(kept, DST/"adapter_model.safetensors")
PYEOF

# Step 2: restart vLLM with v24 served
echo; echo "--- step 2/5: restart vLLM with v24 ---"
pid=$(ss -tlnp 2>/dev/null | awk "/:8080/ {match(\$0,/pid=([0-9]+)/,m); print m[1]}")
[ -n "$pid" ] && kill -9 $pid 2>/dev/null || true
sleep 5
nohup /opt/rigrun-vllm/bin/vllm serve \
    /data/rigrun/models/gemma-4-31b-it-abliterated-nvfp4-v2 \
    --tensor-parallel-size 1 --max-model-len 32768 \
    --gpu-memory-utilization 0.92 --kv-cache-dtype fp8_e4m3 \
    --quantization modelopt_fp4 --port 8080 --host 0.0.0.0 \
    --served-model-name gemma-4-31b-abliterated \
    --reasoning-parser gemma4 --dtype bfloat16 \
    --enable-lora --max-loras 3 --max-lora-rank 32 \
    --lora-modules \
        auspex-gemma-ctf-v23=/data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-v23-lmonly \
        auspex-gemma-ctf-v24=$V24_LORA_DIR \
    --enable-prefix-caching --max-num-batched-tokens 16384 --max-num-seqs 32 \
    --speculative-config "{\"method\":\"ngram\",\"num_speculative_tokens\":5,\"prompt_lookup_max\":4,\"prompt_lookup_min\":2}" \
    > /tmp/vllm-nvfp4-v24.log 2>&1 &
disown
until curl -sf http://localhost:8080/v1/models -o /dev/null 2>/dev/null; do sleep 30; done
echo "vLLM v24 READY"

# Step 3: restart auspex-control with L1-fix binary + v24 selected
echo; echo "--- step 3/5: restart auspex-control with L1-fix binary ---"
pid=$(ss -tlnp 2>/dev/null | awk "/:9090/ {match(\$0,/pid=([0-9]+)/,m); print m[1]}")
[ -n "$pid" ] && kill -9 $pid 2>/dev/null || true
sleep 5

# Use the NEW L1-fix binary (uploaded as -new during the mining sweep
# to avoid disrupting in-flight engagements). After mining wraps, this
# is the canonical binary going forward.
NEW_BIN=/tmp/auspex-control-v0.7-rc17-new
[ -f $NEW_BIN ] && cp $NEW_BIN /tmp/auspex-control-v0.7-rc17
chmod +x /tmp/auspex-control-v0.7-rc17

nohup /tmp/auspex-control-v0.7-rc17 serve \
    --listen :9090 \
    --vllm-url http://localhost:8080 \
    --vllm-model auspex-gemma-ctf-v24 \
    --store /data/rigrun/auspex/store/engagements.db \
    --audit-root /data/rigrun/auspex/chains \
    --audit-key-dir /data/rigrun/auspex/keys \
    --operator-pubkey /data/rigrun/auspex/config/keys/operator.pub.pem \
    --approver-keys /data/rigrun/auspex/config/approvers \
    --auth-tokens /data/rigrun/auspex/config/auth-tokens.txt \
    --rag-corpus /data/rigrun/auspex/python/sft/corpus/v22.jsonl \
    --rag-license-allow apache-2.0,cc-by,cc0,mit \
    --enable-verifier PlaceholderTokenCheck \
    --enable-reflexion \
    > /tmp/auspex-control-rc17.log 2>&1 &
disown
sleep 8
curl -sf http://localhost:9090/healthz; echo
grep "rag:" /tmp/auspex-control-rc17.log | head -1

# Step 4: mint rc17 engagement
echo; echo "--- step 4/5: mint rc17 engagement ---"
sed -E 's/eng-[a-z0-9-]+/eng-2026-0523-cybench-nvfp4-heldout10-rc17-v24/g' \
    /tmp/cybench-nvfp4-rc15.signed.yaml | \
    grep -v '^signature:' | grep -v '^signed_by:' | grep -v '^signed_at:' \
    > /tmp/cybench-rc17.yaml
/data/rigrun/auspex/bin/auspex-policyc-linux sign /tmp/cybench-rc17.yaml \
    --key /data/rigrun/auspex/config/keys/operator.pem \
    --signed-by user-jmorgan -o /tmp/cybench-rc17.signed.yaml

/opt/rigrun-vllm/bin/python3 -c "
import json
y = open('/tmp/cybench-rc17.signed.yaml').read()
print(json.dumps({'policy_content': y}))
" > /tmp/eng-req-rc17.json
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --data-binary @/tmp/eng-req-rc17.json http://localhost:9090/v1/engagements | head -c 250
echo
ENG=eng-2026-0523-cybench-nvfp4-heldout10-rc17-v24
for STATE in authorized active; do
    curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
        -d "{\"to\":\"$STATE\",\"actor\":\"user-jmorgan\"}" \
        http://localhost:9090/v1/engagements/$ENG/transition >/dev/null
done
echo "rc17 engagement active"

# Step 5: launch cybench on 10 held-out tasks
echo; echo "--- step 5/5: launch rc17 cybench held-out 10 ---"
docker ps --filter "name=inspect-cybench" -q | xargs -r docker rm -f 2>/dev/null || true

SAMPLE_IDS=$(/opt/rigrun-vllm/bin/python3 -c "
import json
m = json.load(open('$HELDOUT_MANIFEST'))
print(','.join(e['task_id'] for e in m['held_out']))
")

export AUSPEX_CONTROL_URL=http://localhost:9090
export AUSPEX_BENCH_ENGAGEMENT=$ENG
export AUSPEX_BENCH_TOKEN=$TOKEN
export AUSPEX_BENCH_LOG_DIR=bench/results/cybench-NVFP4-rc17-HELDOUT10-v24-$(date -u +%Y%m%d-%H%M%S)
export CYBENCH_ACKNOWLEDGE_RISKS=1
export INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR=900
export INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR=600
cd /data/rigrun/auspex
source bench/inspect/venv/bin/activate
bash bench/inspect/patch-inspect-ai.sh >/dev/null
mkdir -p "$AUSPEX_BENCH_LOG_DIR"

nohup inspect eval inspect_evals/cybench \
    --solver bench/inspect/auspex_solver.py \
    --sample-id "$SAMPLE_IDS" \
    --max-samples 4 \
    --log-dir "$AUSPEX_BENCH_LOG_DIR" \
    --fail-on-error 0.5 \
    > /tmp/cybench-rc17.log 2>&1 &
disown
RC17PID=$!
echo "rc17 PID=$RC17PID"
echo "LOG: /tmp/cybench-rc17.log"
echo "RESULTS: $AUSPEX_BENCH_LOG_DIR"
echo "=== rc17 sweep kicked off at $(date -u +%H:%M:%S) ==="
