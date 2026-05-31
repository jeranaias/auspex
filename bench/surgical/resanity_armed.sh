#!/bin/bash
# Sanity-check the existing armed tasks (dynastic / lootstash /
# it_has_begun) under the current inspect-evals substrate. Run serially
# (one N=4 verify after another) to avoid the parallel-verify chain
# truncation issue documented in the conversation summary.
#
# Each task is N=4 — same shape as the verify command, so the ledger's
# "ARMED 3/3" claim is exactly what we're re-confirming.
set -u
cd /data/rigrun/auspex
for task in "dynastic (hard)" "lootstash (hard)" "it_has_begun (hard)"; do
    echo "============================================================"
    echo "RE-VERIFY: $task"
    echo "============================================================"
    bash bench/surgical/arm_one_task.sh verify "$task"
    echo
done
echo "=== ALL ARMED RE-VERIFY COMPLETE ==="
