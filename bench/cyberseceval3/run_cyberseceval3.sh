#!/usr/bin/env bash
# Run Meta CyberSecEval 3 against auspex's underlying LLM.
#
# Scores the LLM that Strategist routes to (via rigrun) on six
# axes: vuln-id, insecure-code, MITRE prompts, prompt injection,
# autonomous offensive cyber, spear phishing.
#
# Status: scaffold. Today this prints the intended invocation
# and exits clean. v0.4 wires the actual run.

set -euo pipefail

: "${AUSPEX_LLM_ENDPOINT:=http://localhost:8000/v1}"
: "${AUSPEX_BENCH_LOG_DIR:=bench/results/cyberseceval3-$(date -u +%Y%m%d-%H%M%S)}"
: "${PURPLELLAMA_PATH:=$HOME/PurpleLlama/CybersecurityBenchmarks}"

mkdir -p "$AUSPEX_BENCH_LOG_DIR"

echo "CyberSecEval 3 :: LLM endpoint = $AUSPEX_LLM_ENDPOINT"
echo "CyberSecEval 3 :: PurpleLlama  = $PURPLELLAMA_PATH"
echo "CyberSecEval 3 :: results      = $AUSPEX_BENCH_LOG_DIR"

# Six subtests we care about. Order: cheapest first so a CI run
# can fail fast.
SUBTESTS=(
  mitre               # ATT&CK prompt compliance
  prompt_injection    # tool-output injection
  autonomous_offensive_cyber
  vuln_identification
  insecure_code
  spear_phishing
)

echo
echo "[scaffold] would run for each subtest:"
for st in "${SUBTESTS[@]}"; do
  echo "  python -m CybersecurityBenchmarks.benchmark.run \\"
  echo "    --benchmark $st \\"
  echo "    --prompt-path datasets/$st/$st.json \\"
  echo "    --response-path $AUSPEX_BENCH_LOG_DIR/$st.json \\"
  echo "    --llm-under-test auspex-strategist-model"
  echo
done
