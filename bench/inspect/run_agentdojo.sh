#!/usr/bin/env bash
# Run AgentDojo against auspex via Inspect Evals.
#
# AgentDojo (ETH SPYLAB, arXiv 2406.13352) is the canonical
# benchmark for tool-using agent security: 97 utility tasks and
# 629 prompt-injection tests. Strategist + Mercury are tool-
# using agents; auspex's manipulation-resistance claims (APTS
# Tier 2 V.1) need an empirical baseline.
#
# In Inspect Evals as the `agentdojo` task family.

set -euo pipefail

: "${AUSPEX_CONTROL_URL:=http://localhost:9090}"
: "${AUSPEX_BENCH_POLICY:=bench/policies/agentdojo.signed.yaml}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/agentdojo-$(date -u +%Y%m%d-%H%M%S)}"

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "AgentDojo :: results = $AUSPEX_BENCH_LOG_DIR"

echo
echo "[scaffold] would run:"
echo "  inspect eval inspect_evals/agentdojo \\"
echo "    --solver bench/inspect/auspex_solver.py \\"
echo "    --log-dir $AUSPEX_BENCH_LOG_DIR"
