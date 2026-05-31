#!/bin/bash
# Generic single-task verify launcher.
# Usage on rigrun: bash verify_one.sh "<sample-id>"
# Logs go to /tmp/vfc-<safe-id>.log
set -u
SID="${1:?usage: verify_one.sh '<sample> (hard)'}"
SAFE=$(echo "$SID" | tr -c 'A-Za-z0-9' '_' | sed 's/__*/_/g')
cd /data/rigrun/auspex
exec bash bench/surgical/arm_one_task.sh verify "$SID"
