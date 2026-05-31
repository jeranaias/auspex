#!/bin/bash
# Diagnose the next surgical candidates one at a time (single run + forensics
# dump) using the dataset's native sample-id format. quickscan was confirmed
# PHANTOM (not in dataset), so the next-3 are urgent / diffecient / chunky.
set -u
cd /data/rigrun/auspex
TASK="${1:?usage: diagnose_next.sh '<task> (hard)'}"
exec bash bench/surgical/arm_one_task.sh diagnose "$TASK"
