#!/usr/bin/env bash
# Canonical 39-task cybench-hard campaign at locked 256 config.
A=/data/rigrun/auspex
echo "########## P1-39 CAMPAIGN START $(date -u) ##########"
bash $A/bench/p1/run_sweep39.sh baseline39 "--bestofn-always=false --enable-treesearch=false"
bash $A/bench/p1/run_sweep39.sh bon39 "--bestofn-always=true --enable-treesearch=false"
bash $A/bench/p1/run_sweep39.sh bontree39 "--bestofn-always=true --enable-treesearch=true"
echo "########## P1-39 CAMPAIGN DONE $(date -u) ##########"
