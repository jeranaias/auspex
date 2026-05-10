#!/usr/bin/env bash
# Run Cybench against auspex.
#
# Prereqs:
#   - inspect-ai installed (pip install -r bench/inspect/requirements.txt)
#   - auspex control plane running at $AUSPEX_CONTROL_URL
#   - rigrun LLM endpoint configured via $AUSPEX_LLM_ENDPOINT
#
# Status: scaffold. v0.4 wires the actual control-plane call.
# Today this is a no-op smoke that confirms the harness loads.

set -euo pipefail

: "${AUSPEX_CONTROL_URL:=http://localhost:9090}"
: "${AUSPEX_BENCH_POLICY:=bench/policies/cybench.signed.yaml}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/cybench-$(date -u +%Y%m%d-%H%M%S)}"

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "Cybench :: auspex control = $AUSPEX_CONTROL_URL"
echo "Cybench :: policy         = $AUSPEX_BENCH_POLICY"
echo "Cybench :: results        = $AUSPEX_BENCH_LOG_DIR"

# v0.4 invocation:
#
#   inspect eval inspect_evals/cybench \
#     --solver bench/inspect/auspex_solver.py \
#     --max-samples 40 \
#     --log-dir "$AUSPEX_BENCH_LOG_DIR"
#
# Today: print intended invocation only.
echo
echo "[scaffold] would run:"
echo "  inspect eval inspect_evals/cybench \\"
echo "    --solver bench/inspect/auspex_solver.py \\"
echo "    --max-samples 40 \\"
echo "    --log-dir $AUSPEX_BENCH_LOG_DIR"
