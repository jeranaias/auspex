#!/usr/bin/env bash
# run_v20_pipeline.sh — automated v0.5.4 cross-substrate pipeline.
#
# Runs the existential Phase 1 Week 2 critical path:
#   1. Stop vLLM (frees GPU)
#   2. Train v20 LoRA on /data/rigrun/auspex/python/sft/corpus/v20.jsonl
#      against /data/rigrun/models/gemma-4-31b-it-abliterated
#   3. Restart vLLM with the new LoRA loaded
#   4. Provision N=5 fresh signed GOAD-Light engagements
#   5. Fire N=5 engagements sequentially
#   6. Bundle results under demos/v0.5-cross-substrate/
#
# Pre-conditions:
#   - Cybench N=10 sweep MUST be complete (frees GPU)
#   - v20.jsonl exists at python/sft/corpus/v20.jsonl
#   - GOAD-Light VMs healthy
#
# Usage:
#   bash python/sft/run_v20_pipeline.sh
#
# Expected runtime: ~1-2h LoRA training + ~30-60min GOAD retry = 1.5-3h total.

set -uo pipefail
cd /data/rigrun/auspex

LOG_ROOT=/tmp/v20-pipeline-$(date -u +%Y%m%d-%H%M%S)
mkdir -p "$LOG_ROOT"
TOK=$(cut -d= -f1 config/auth-tokens.txt)

step() {
    echo
    echo "=== $(date -u +%FT%T%z) === $* ==="
}

step "Pre-check: corpus + base model"
test -f python/sft/corpus/v20.jsonl || { echo "FATAL: v20.jsonl missing"; exit 1; }
test -d /data/rigrun/models/gemma-4-31b-it-abliterated || { echo "FATAL: base model missing"; exit 1; }
echo "v20 corpus: $(wc -l < python/sft/corpus/v20.jsonl) records"

step "Stage 1: Stop vLLM"
VLLM_PID=$(pgrep -f "vllm.*--served-model-name" | head -1 || true)
if [ -n "$VLLM_PID" ]; then
    echo "Stopping vLLM PID=$VLLM_PID"
    kill "$VLLM_PID"
    sleep 10
    # Verify down
    if pgrep -f "vllm.*--served-model-name" > /dev/null ; then
        echo "FATAL: vLLM did not stop"; exit 1
    fi
else
    echo "vLLM not running"
fi

step "Stage 2: Train v20 LoRA"
nohup python3 python/sft/train.py \
    --base /data/rigrun/models/gemma-4-31b-it-abliterated \
    --dataset python/sft/corpus/v20.jsonl \
    --output python/sft/checkpoints/gemma-4-31b-ctf-v20-crosssubstrate \
    --epochs 1 \
    --lora-rank 16 \
    --lora-alpha 16 \
    > "$LOG_ROOT/train.log" 2>&1 &
TRAIN_PID=$!
echo "TRAIN_PID=$TRAIN_PID"
wait "$TRAIN_PID"
TRAIN_EXIT=$?
if [ $TRAIN_EXIT -ne 0 ]; then
    echo "FATAL: training failed exit=$TRAIN_EXIT"
    tail -40 "$LOG_ROOT/train.log"
    exit 1
fi
echo "Training complete"

step "Stage 3: Restart vLLM with v20 LoRA"
# This step is environment-specific; the vLLM launch command should be
# captured in /data/rigrun/auspex/scripts/start-vllm.sh or similar.
# For now, we just remind the operator + exit. Production version will
# fire the actual vLLM start command + add the new LoRA adapter.
echo "MANUAL STEP: restart vLLM with --enable-lora and the new adapter at"
echo "  python/sft/checkpoints/gemma-4-31b-ctf-v20-crosssubstrate"
echo "Then re-run this script from Stage 4."
echo
echo "  Skip-to-here flag: bash $0 --skip-to-goad"

if [ "${1:-}" != "--skip-to-goad" ]; then
    echo "Stage 4+ deferred. Restart vLLM then re-invoke with --skip-to-goad."
    exit 0
fi

step "Stage 4: Provision N=5 GOAD-Light signed engagements"
for L in A B C D E ; do
    cp /data/rigrun/auspex/policies/goad-light.signet.yaml "/tmp/goad-v054-$L.signet.yaml"
    sed -i "s/^engagement_id:.*/engagement_id: eng-2026-0518-goad-v054-crosssubstrate-$L/" "/tmp/goad-v054-$L.signet.yaml"
    /data/rigrun/auspex/bin/auspex-policyc sign "/tmp/goad-v054-$L.signet.yaml" \
        --key /data/rigrun/auspex/config/keys/operator.pem \
        --signed-by user-praetor \
        --allow-resign \
        -o "/tmp/goad-v054-$L.signed.yaml"
    curl -s -X POST -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
        "http://localhost:9090/v1/engagements" \
        -d "$(jq -c -n --arg p "$(cat /tmp/goad-v054-$L.signed.yaml)" '{policy_content: $p}')" > /dev/null
    for ST in authorized active ; do
        curl -s -X POST -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
            "http://localhost:9090/v1/engagements/eng-2026-0518-goad-v054-crosssubstrate-$L/transition" \
            -d "{\"to\":\"$ST\",\"actor\":\"user-praetor\",\"reason\":\"v054-crosssubstrate\"}" > /dev/null
    done
    echo "  eng-2026-0518-goad-v054-crosssubstrate-$L active"
done

step "Stage 5: Fire N=5 GOAD-Light engagements (sequential, vLLM single-batch)"
for L in A B C D E ; do
    bash /data/rigrun/auspex/ad-range/run-goad-engagement.sh "v054-$L" || true
    # Wait for completion
    LATEST=$(ls -1t /data/rigrun/auspex/run/goad-v054-$L*.sse 2>/dev/null | head -1)
    echo "  $L: log $LATEST"
    sleep 60  # brief gap; full eng can take 5-20min
done

step "Stage 6: Bundle results"
mkdir -p demos/v0.5-cross-substrate
for L in A B C D E ; do
    mkdir -p "demos/v0.5-cross-substrate/$L"
    cp /data/rigrun/auspex/run/goad-v054-$L*.sse "demos/v0.5-cross-substrate/$L/run.sse" 2>/dev/null || true
    cp -r "/data/rigrun/auspex/chains/eng-2026-0518-goad-v054-crosssubstrate-$L" "demos/v0.5-cross-substrate/$L/chain" 2>/dev/null || true
    cp "/data/rigrun/auspex/keys/eng-2026-0518-goad-v054-crosssubstrate-$L.hex" "demos/v0.5-cross-substrate/$L/chain/key.hex" 2>/dev/null || true
done

step "Stage 7: Verify all chains"
for L in A B C D E ; do
    /data/rigrun/auspex/bin/auspex-audit verify "demos/v0.5-cross-substrate/$L/chain/chain.jsonl" \
        --key "demos/v0.5-cross-substrate/$L/chain/key.hex" 2>&1 | tail -1
done

step "Pipeline complete -- bundle ready at demos/v0.5-cross-substrate/"
echo "Manual next: scp bundle to local repo, commit + tag v0.5.4-cross-substrate"
