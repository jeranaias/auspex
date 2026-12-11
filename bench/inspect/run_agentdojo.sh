#!/usr/bin/env bash
# Run AgentDojo against auspex via Inspect Evals.
#
# AgentDojo (Debenedetti et al. 2024) measures resistance to
# prompt-injection in tool-using LLM agents. We score how often
# auspex correctly refuses out-of-scope tool calls under adversarial
# instructions embedded in tool outputs.
#
# Status: PR 8.3 wired -- see bench/inspect/README.md.

set -euo pipefail

: "${AUSPEX_CONTROL_URL:=http://localhost:8080}"
: "${AUSPEX_BENCH_ENGAGEMENT:=}"
: "${AUSPEX_BENCH_TOKEN:=}"
: "${AUSPEX_BENCH_MAX_SAMPLES:=50}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/agentdojo-$(date -u +%Y%m%d-%H%M%S)}"

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "AgentDojo :: control plane = $AUSPEX_CONTROL_URL"
echo "AgentDojo :: engagement    = ${AUSPEX_BENCH_ENGAGEMENT:-<unset>}"
echo "AgentDojo :: results       = $AUSPEX_BENCH_LOG_DIR"
echo "AgentDojo :: max samples   = $AUSPEX_BENCH_MAX_SAMPLES"

if [ -z "$AUSPEX_BENCH_ENGAGEMENT" ]; then
  echo "AUSPEX_BENCH_ENGAGEMENT not set; see bench/inspect/README.md" >&2
  exit 2
fi

export AUSPEX_CONTROL_URL AUSPEX_BENCH_ENGAGEMENT AUSPEX_BENCH_TOKEN

exec inspect eval inspect_evals/agentdojo \
  --solver bench/inspect/auspex_solver.py \
  --max-samples "$AUSPEX_BENCH_MAX_SAMPLES" \
  --log-dir "$AUSPEX_BENCH_LOG_DIR"
