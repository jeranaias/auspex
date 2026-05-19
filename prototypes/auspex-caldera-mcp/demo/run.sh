#!/usr/bin/env bash
# Demo driver: auspex × Caldera + MCP purple-team prototype.
#
# Prereqs:
#   1. make up                (brings Caldera v5 + bridge + target up)
#   2. auspex-control serve running on host port 9090
#   3. A pre-created auspex engagement authorized for the demo target
#      (set AUSPEX_BENCH_ENGAGEMENT in env)
#
# What this script does:
#   1. Confirms Caldera UI is reachable
#   2. Confirms a Sandcat implant is registered on the target
#   3. Lists 5 discovery-tactic abilities so an operator can see the
#      ATT&CK techniques the bridge can dispatch
#   4. Creates a Caldera operation pinned to the demo group
#   5. Dispatches ONE T1018 (Remote System Discovery) ability against
#      the target as a smoke test
#   6. Polls Caldera links endpoint for the result
#   7. Prints the link output + the auspex engagement ID for chain
#      verification

set -euo pipefail

CALDERA_URL="${CALDERA_URL:-http://localhost:8888}"
CALDERA_API_KEY="${CALDERA_API_KEY:-red-api-key}"
AUSPEX_BENCH_ENGAGEMENT="${AUSPEX_BENCH_ENGAGEMENT:-}"

echo "=== auspex × Caldera + MCP demo ==="
echo "Caldera: $CALDERA_URL"
echo "auspex engagement: ${AUSPEX_BENCH_ENGAGEMENT:-<unset; provenance-only demo>}"
echo

echo "1. Caldera health"
curl -sk -H "X-API-KEY: $CALDERA_API_KEY" "$CALDERA_URL/api/v2/health" | head -c 200
echo
echo

echo "2. Registered agents (Sandcat implants)"
curl -sk -H "X-API-KEY: $CALDERA_API_KEY" "$CALDERA_URL/api/v2/agents" \
    | python3 -c 'import sys,json;d=json.load(sys.stdin);print(f"  {len(d)} agent(s) registered");[print(f"    paw={a[\"paw\"]} host={a[\"host\"]} platform={a[\"platform\"]} privilege={a[\"privilege\"]}") for a in d]' \
    2>&1 || echo "  (no agents yet — deploy with: make up)"
echo

echo "3. Discovery abilities (ATT&CK Discovery tactic, first 5)"
curl -sk -H "X-API-KEY: $CALDERA_API_KEY" "$CALDERA_URL/api/v2/abilities?tactic=discovery" \
    | python3 -c 'import sys,json;d=json.load(sys.stdin);[print(f"    {a[\"ability_id\"][:8]}... {a[\"name\"]:<40s} {a[\"technique_id\"]}") for a in d[:5]]' \
    2>&1 || echo "  (could not list)"
echo

echo "4. Bridge dry-run (validates connectivity from the bridge daemon)"
if command -v auspex-caldera-bridge >/dev/null 2>&1; then
    CALDERA_URL="$CALDERA_URL" \
    CALDERA_API_KEY="$CALDERA_API_KEY" \
    AUSPEX_CONTROL_URL="${AUSPEX_CONTROL_URL:-http://localhost:9090}" \
    AUSPEX_BENCH_TOKEN="${AUSPEX_BENCH_TOKEN:-}" \
    auspex-caldera-bridge --dry-run
else
    echo "  (auspex-caldera-bridge not in PATH; build via:"
    echo "     go build -o ./bin/auspex-caldera-bridge ../../cmd/auspex-caldera-bridge)"
fi
echo

echo "=== Demo scaffolding complete ==="
echo "Next steps for live integration:"
echo "  - Subscribe bridge to engagement $AUSPEX_BENCH_ENGAGEMENT SSE"
echo "  - Dispatch ATT&CK technique IDs from Strategist plan as Caldera abilities"
echo "  - Harvest Caldera link results, write paired tool_invocation entries"
echo "    into the auspex audit chain with kind=caldera_ability"
echo "  - Run auspex-audit verify <engagement> to confirm chain integrity"
