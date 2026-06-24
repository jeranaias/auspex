#!/usr/bin/env bash
# Pre-mint a POOL of signed, active engagements for CONCURRENT P1 runs.
#
# Why: all inspect samples currently share ONE engagement -> ONE HMAC audit
# chain -> every concurrent task contends on that chain's append mutex and the
# chain becomes a single interleaved blob that's awkward to attribute per task.
# Minting one engagement per concurrent slot (or per task) gives each agent its
# own chain: zero append contention + clean per-task scoring. Pair with the
# solver's AUSPEX_BENCH_ENGAGEMENT_POOL env (round-robin assignment).
#
# Prints the comma-separated engagement-id list on stdout so callers can do:
#   POOL=$(bash mint_pool.sh eng-p1-baseline39-pool 39)
#   AUSPEX_BENCH_ENGAGEMENT_POOL="$POOL" inspect eval ... --max-samples 39
#
# Usage: mint_pool.sh <prefix> <count>
#   prefix : engagement-id prefix, e.g. eng-p1-baseline39-pool
#   count  : engagements to mint. Set >= --max-samples; set = number of tasks
#            for perfect one-chain-per-task isolation.
set -euo pipefail
PREFIX="${1:?prefix}"; COUNT="${2:?count}"
A=/data/rigrun/auspex
TOKEN="${AUSPEX_BENCH_TOKEN:-bench-9f4611a1992e3c7f288367e39b9863d47cd2a6da650feff4}"
CTRL="${AUSPEX_CONTROL_URL:-http://localhost:9200}"
TPL="${AUSPEX_POLICY_TPL:-/tmp/cybench-nvfp4-rc15.signed.yaml}"
KEY="$A/config/keys/operator.pem"
POLICYC="$A/bin/auspex-policyc-linux"
PY="${AUSPEX_PY:-/opt/rigrun-vllm/bin/python3}"

ids=()
for i in $(seq -w 1 "$COUNT"); do
  ENG="${PREFIX}-${i}"
  # Re-stamp the template's engagement id, strip the old signature block, re-sign.
  sed -E "s/eng-[a-z0-9-]+/$ENG/g" "$TPL" \
    | grep -vE '^(signature|signed_by|signed_at):' > "/tmp/$ENG.yaml"
  "$POLICYC" sign "/tmp/$ENG.yaml" --key "$KEY" --signed-by user-jmorgan \
    -o "/tmp/$ENG.signed.yaml" >/dev/null
  "$PY" -c "import json;print(json.dumps({'policy_content':open('/tmp/$ENG.signed.yaml').read()}))" \
    > "/tmp/$ENG.req.json"
  curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --data-binary "@/tmp/$ENG.req.json" "$CTRL/v1/engagements" >/dev/null
  for st in authorized active; do
    curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
      -d "{\"to\":\"$st\",\"actor\":\"user-jmorgan\"}" \
      "$CTRL/v1/engagements/$ENG/transition" >/dev/null
  done
  ids+=("$ENG")
done
( IFS=,; echo "${ids[*]}" )
