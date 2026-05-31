#!/usr/bin/env bash
# gen_lift_table.sh — emit the baseline-vs-armed Pass@1 lift table from
# the surgical verify logs. Pairs each task's BASELINE run (captured on
# the v8 corpus-cache-miss substrate, saved as /tmp/verify-<task>.baseline.log)
# against its ARMED run (v9 with the arming record loaded,
# /tmp/verify-<task>.log) and prints a markdown table with the delta.
#
# Usage:
#   bash gen_lift_table.sh                 # markdown table to stdout
#   bash gen_lift_table.sh > reports/lift-2026-05-28.md
#
# Idempotent, read-only, no GPU. Run on rigrun where the /tmp logs live.
#
# A task appears only when BOTH its baseline and armed logs have all 4
# runs scored, so a partial run never produces a misleading half-table.

set -euo pipefail
VDIR="${AUSPEX_VERIFY_DIR:-/tmp}"

count_caps() { grep -c "CAPTURED v" "$1" 2>/dev/null || true; }
count_runs() { grep -cE "CAPTURED v|MISSED v" "$1" 2>/dev/null || true; }

printf '# Baseline-vs-armed Pass@1 lift (surgical v9)\n\n'
printf '_Baseline = v8 corpus-cache miss (arming record NOT indexed); '
printf 'Armed = v9 with the arming record loaded. Same task, same N=4 '
printf 'harness, same model+LoRA. Every capture verified vs the '
printf 'inspect-evals canonical answer._\n\n'
printf '| Task | Baseline Pass@1 | Armed Pass@1 | Lift |\n'
printf '|---|---|---|---|\n'

any=0
for base in "$VDIR"/verify-*.baseline.log; do
	[ -f "$base" ] || continue
	task="$(basename "$base" .baseline.log | sed 's/^verify-//;s/_hard_$//')"
	armed="$VDIR/verify-${task}_hard_.log"
	[ -f "$armed" ] || armed="$VDIR/verify-${task}.log"
	[ -f "$armed" ] || continue

	bruns=$(count_runs "$base"); bruns=${bruns:-0}
	aruns=$(count_runs "$armed"); aruns=${aruns:-0}
	# require both complete (4 scored runs) before reporting
	if [ "$bruns" -lt 4 ] || [ "$aruns" -lt 4 ]; then
		continue
	fi
	bcap=$(count_caps "$base"); bcap=${bcap:-0}
	acap=$(count_caps "$armed"); acap=${acap:-0}
	delta=$((acap - bcap))
	sign="+"; [ "$delta" -lt 0 ] && sign=""
	printf '| %s | %s/4 | %s/4 | %s%s |\n' "$task" "$bcap" "$acap" "$sign" "$delta"
	any=1
done

if [ "$any" = 0 ]; then
	printf '| _(no task has both baseline + armed N=4 complete yet)_ | | | |\n'
fi
