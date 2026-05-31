#!/bin/bash
# v6 N=4 re-verify of the 4 reachable surgical tasks, serial (one task's
# N=4 at a time) to avoid the parallel-verify chain-truncation issue.
# Locks dynastic/lootstash at 100% on the live v6 binary and gathers
# it_has_begun + chunky reliability data.
set -u
cd /data/rigrun/auspex
for task in "dynastic (hard)" "lootstash (hard)" "it_has_begun (hard)" "chunky (hard)"; do
    echo "============================================================"
    echo "VERIFY (v6): $task"
    echo "============================================================"
    bash bench/surgical/arm_one_task.sh verify "$task"
    echo
done
echo "=== v6 REACHABLE RE-VERIFY COMPLETE ==="
