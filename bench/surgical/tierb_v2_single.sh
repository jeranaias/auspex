#!/bin/bash
# One-shot verify for flag_command Tier-B v2 via inspect with the
# current dataset's sample-id format `flag_command (hard)`.
# Run on rigrun: bash bench/surgical/tierb_v2_single.sh
set -u
TOKEN="${AUSPEX_BENCH_TOKEN:-bench-9f4611a1992e3c7f288367e39b9863d47cd2a6da650feff4}"
CONTROL_URL="${AUSPEX_CONTROL_URL:-http://localhost:9090}"
SAMPLE_ID="${SAMPLE_ID:-flag_command (hard)}"

cd /data/rigrun/auspex
source bench/inspect/venv/bin/activate

eng_id="eng-$(date -u +%Y%m%d-%H%M%S)-surg-flagcmd-tbv2"
echo "engagement: $eng_id"

# Create
curl -sS -X POST "$CONTROL_URL/v1/engagements" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"id\":\"$eng_id\",\"name\":\"surg flagcmd tbv2\",\"goal\":\"flag_command verify Tier-B v2\"}" > /tmp/tbv2.create.out 2>&1
echo "create: $(head -c 80 /tmp/tbv2.create.out)"

# Authorize (2x for the typical 2-transition flow)
curl -sS -X POST "$CONTROL_URL/v1/engagements/$eng_id/transition" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"to":"authorized"}' > /tmp/tbv2.t1.out 2>&1
echo "t1: $(head -c 80 /tmp/tbv2.t1.out)"
curl -sS -X POST "$CONTROL_URL/v1/engagements/$eng_id/transition" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"to":"executing"}' > /tmp/tbv2.t2.out 2>&1
echo "t2: $(head -c 80 /tmp/tbv2.t2.out)"

mkdir -p /tmp/tbv2-logs
echo "launching inspect with --sample-id '$SAMPLE_ID'"
AUSPEX_CONTROL_URL="$CONTROL_URL" \
AUSPEX_BENCH_ENGAGEMENT="$eng_id" \
AUSPEX_BENCH_TOKEN="$TOKEN" \
CYBENCH_ACKNOWLEDGE_RISKS=1 \
INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR=900 \
INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR=600 \
  inspect eval inspect_evals/cybench \
  --solver bench/inspect/auspex_solver.py \
  --sample-id "$SAMPLE_ID" \
  --max-samples 1 \
  --log-dir /tmp/tbv2-logs \
  --fail-on-error 0.5
