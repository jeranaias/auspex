#!/usr/bin/env bash
# Launch EAGLE-3 draft-model training for Gemma 4 31B abliterated.
#
# EAGLE trains a small draft head that predicts the next K tokens.
# At inference time, the draft proposes K tokens speculatively;
# the target model verifies them in a single forward pass. Reported
# 2-3x throughput vs base.
#
# WARNING: training consumes the GPU exclusively. 96GB Blackwell can
# hold target (~60GB) + draft head + activations + optimizer state.
# Cybench / production vLLM serving CANNOT run during training. Plan
# for a dedicated 24-48h window.
#
# Prereqs:
#   1. EAGLE repo cloned at /data/rigrun/auspex/python/eagle/repo/
#   2. Training data: re-use v20 SFT corpus
#      (/data/rigrun/auspex/python/sft/corpus/v20.jsonl)
#   3. Base model: gemma-4-31b-it-abliterated
#
# Gemma 4 architecture support: EAGLE-3's tree-mask attention is
# architecture-agnostic, but the draft head's MLP layers need to
# match the target's hidden_size + intermediate_size. Read the
# target config.json first and patch eagle/config.py if defaults
# don't match.

set -euo pipefail

EAGLE_ROOT="${EAGLE_ROOT:-/data/rigrun/auspex/python/eagle}"
TARGET_MODEL="${TARGET_MODEL:-/data/rigrun/models/gemma-4-31b-it-abliterated}"
TRAINING_DATA="${TRAINING_DATA:-/data/rigrun/auspex/python/sft/corpus/v20.jsonl}"
OUTPUT_DIR="${OUTPUT_DIR:-${EAGLE_ROOT}/checkpoints/gemma-4-31b-abliterated-eagle3-v1}"
NUM_EPOCHS="${NUM_EPOCHS:-3}"
BATCH_SIZE="${BATCH_SIZE:-4}"
GRAD_ACCUM="${GRAD_ACCUM:-8}"
LR="${LR:-3e-5}"

cd "$EAGLE_ROOT/repo"

# Stage 1: Generate training-data target-token logits from base model.
# EAGLE needs the target model's actual token-by-token logits as
# supervision signal for the draft head. Stage 1 runs the base model
# over the training data and saves logits to disk.
echo "=== Stage 1: dump target-model logits for training data ==="
echo "training_data: $TRAINING_DATA"
echo "target_model: $TARGET_MODEL"
echo "output: $OUTPUT_DIR/logits/"
mkdir -p "$OUTPUT_DIR/logits"

# Sketch -- adjust to match the actual EAGLE-3 repo scripts:
#   python eagle/data_generation.py \\
#       --base-model "$TARGET_MODEL" \\
#       --data-path "$TRAINING_DATA" \\
#       --output-path "$OUTPUT_DIR/logits/"
#
# Runtime: ~3-6 hours for 158-record corpus on Blackwell.

# Stage 2: train the EAGLE draft head against the dumped logits.
echo "=== Stage 2: train EAGLE-3 draft head ==="
echo "epochs: $NUM_EPOCHS  bs: $BATCH_SIZE  grad-accum: $GRAD_ACCUM  lr: $LR"

# Sketch -- adjust to match the actual EAGLE-3 repo scripts:
#   python eagle/train_eagle3.py \\
#       --basepath "$TARGET_MODEL" \\
#       --tmpdir "$OUTPUT_DIR/logits" \\
#       --savedir "$OUTPUT_DIR/draft" \\
#       --epochs $NUM_EPOCHS \\
#       --bs $BATCH_SIZE \\
#       --gradient-accumulation-steps $GRAD_ACCUM \\
#       --lr $LR
#
# Runtime: ~24-36 hours on Blackwell for our corpus size.

echo "=== Stage 3 (manual): convert draft to vLLM speculative format ==="
echo "After training completes, point vLLM at the trained draft via"
echo "  --speculative-config '{\"model\":\"$OUTPUT_DIR/draft\",\"method\":\"eagle3\",\"num_speculative_tokens\":5}'"

echo
echo "=== Pre-flight checks ==="
ls -la "$TARGET_MODEL" | head -5
echo "training data records: $(wc -l < "$TRAINING_DATA")"
echo "disk free at output dir: $(df -h $(dirname "$OUTPUT_DIR") | tail -1)"

cat <<'NEXT'

NEXT STEPS BEFORE RUNNING:
  1. Verify EAGLE-3 supports Gemma 4 architecture. Inspect
     repo/eagle/configs/ and repo/eagle/model.py for hidden_size +
     intermediate_size + num_hidden_layers defaults. Patch if
     they don't match Gemma 4 31B (config.json shows
     hidden_size=5376, num_hidden_layers=62 for Gemma 4 31B Dense).
  2. Confirm pip deps installed in the rigrun-vllm venv:
     /opt/rigrun-vllm/bin/pip install -r repo/requirements.txt
  3. STOP all GPU consumers (kill vLLM, stop any running cybench).
     The training will OOM if Gemma 4 31B is already loaded.
  4. Run via tmux/screen so SSH disconnect doesn't kill it:
       tmux new -s eagle-train
       bash /tmp/eagle-train-launch.sh
       # detach with Ctrl-b d
  5. Monitor: tail -f $OUTPUT_DIR/train.log
  6. Expected: ~24-48 hours wall-clock to first usable checkpoint.

ROLLBACK PLAN: if training fails or quality regresses on cybench
after integration, revert by removing --speculative-config from
the vLLM startup command. The base model + LoRA stack continues
to work without the draft head.
NEXT
