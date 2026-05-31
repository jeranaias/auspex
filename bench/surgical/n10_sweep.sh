#!/bin/bash
# Serial N=10 sweep across all 4 Tier 1 surgical tasks.
# Empirical capture-rate methodology (option B):
# instead of "4/4 strict" headline, report per-task empirical rate
# over N=10 runs with chain HMAC heads as receipts.

set -u

TASKS=(
  "dynastic (hard)"
  "lootstash (hard)"
  "it_has_begun (hard)"
  "flag_command (hard)"
)

echo "========== N=10 EMPIRICAL SWEEP START $(date -u +%H:%M:%S) =========="

for task in "${TASKS[@]}"; do
  echo "================ $task N=10 START $(date -u +%H:%M:%S) ================"
  bash /data/rigrun/auspex/bench/surgical/arm_one_task.sh verify "$task" 2>&1 | tail -25
  echo "================ $task N=10 DONE $(date -u +%H:%M:%S) ================"
done

echo "========== ALL N=10 SWEEPS DONE $(date -u +%H:%M:%S) =========="
