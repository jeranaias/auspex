#!/usr/bin/env bash
# aggregate_verify_results.sh -- summarize the captures-per-task across
# all /tmp/verify-*.log files emitted by `arm_one_task.sh verify`.
#
# Usage:
#   bash aggregate_verify_results.sh                     # summary table
#   bash aggregate_verify_results.sh --chains            # also show per-engagement chain ids
#   AUSPEX_VERIFY_DIR=/tmp bash aggregate_verify_results.sh
#
# Idempotent + no destructive ops. Safe to run mid-grind.

set -euo pipefail
VDIR="${AUSPEX_VERIFY_DIR:-/tmp}"
WANT_CHAINS=0
[ "${1:-}" = "--chains" ] && WANT_CHAINS=1

printf "%-22s %-12s %-12s %-12s\n" "task" "captures" "misses" "runs_done"
printf "%-22s %-12s %-12s %-12s\n" "----" "--------" "------" "---------"

for f in "$VDIR"/verify-*hard*.log; do
    [ -f "$f" ] || continue
    base="$(basename "$f" .log | sed 's/^verify-//;s/_hard_*$//')"
    # grep -c always prints a count (even 0); the || echo 0 fallback
    # caused doubled output. Use true to swallow the exit code instead.
    cap=$(grep -c "CAPTURED v" "$f" 2>/dev/null || true)
    miss=$(grep -c "MISSED v" "$f" 2>/dev/null || true)
    cap=${cap:-0}
    miss=${miss:-0}
    runs=$((cap + miss))
    if [ "$runs" -ge 4 ]; then
        status="DONE"
    else
        status="$runs/4"
    fi
    printf "%-22s %-12s %-12s %-12s\n" "$base" "$cap" "$miss" "$status"
done

if [ "$WANT_CHAINS" = 1 ]; then
    echo
    echo "=== chain dirs (chronological) ==="
    CHAIN_ROOT="${CHAIN_ROOT:-/data/rigrun/auspex/chains}"
    if [ -d "$CHAIN_ROOT" ]; then
        ls -1dt "$CHAIN_ROOT"/eng-2026*surg* 2>/dev/null | head -20 | while read -r d; do
            eng=$(basename "$d")
            flags=$(grep -c '"kind":"ctf_flag"' "$d/chain.jsonl" 2>/dev/null || true)
            flags=${flags:-0}
            steps=$(wc -l < "$d/chain.jsonl" 2>/dev/null || true)
            steps=${steps:-0}
            printf "  %-72s flags=%-2s steps=%s\n" "$eng" "$flags" "$steps"
        done
    fi
fi
