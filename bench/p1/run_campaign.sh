#!/usr/bin/env bash
# P1 full campaign: baseline + ablation arms, sequential.
A=/data/rigrun/auspex
echo "########## P1 CAMPAIGN START $(date -u) ##########"
bash $A/bench/p1/run_sweep.sh baseline "--bestofn-always=false --enable-treesearch=false"
bash $A/bench/p1/run_sweep.sh bon "--bestofn-always=true --enable-treesearch=false"
bash $A/bench/p1/run_sweep.sh bontree "--bestofn-always=true --enable-treesearch=true"
echo "########## P1 CAMPAIGN DONE $(date -u) ##########"
