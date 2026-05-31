#!/bin/bash
# Launch flag_command Tier-B v2 verify with the dataset's native sample-id.
# The current inspect-evals release renamed sample IDs from
# `flag_command_hard_` to `flag_command (hard)`.
cd /data/rigrun/auspex
exec bash bench/surgical/arm_one_task.sh verify "flag_command (hard)"
