#!/usr/bin/env bash
# patch-inspect-ai.sh -- floor inspect-ai's docker compose --wait-timeout
# to handle slow image-pull / cold-start without short healthcheck-derived
# timeouts producing spurious Sample errors on cybench-hard tasks.
#
# Background: inspect-ai's util/_sandbox/docker/compose.py picks --wait-timeout
# from services_healthcheck_time() when any service declares a healthcheck;
# otherwise it uses COMPOSE_WAIT (600). Several cybench-hard tasks have
# aggressive healthcheck timings (5s interval x 10 retries = 50s) that
# trip on first image pull or cold start, producing:
#
#   TimeoutError("Docker compose command '['up', '--detach', '--wait',
#   '--wait-timeout', '51']' timed out after 50 seconds"))
#
# This patch enforces a configurable MINIMUM via env var
# INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR (default 600s) regardless of
# healthcheck-derived value. Idempotent: re-running is a no-op if the
# marker comment AUSPEX_TIMEOUT_FLOOR_APPLIED is present.
#
# Usage:
#   bash bench/inspect/patch-inspect-ai.sh                  # uses VENV defaults
#   VENV=/path/to/venv bash bench/inspect/patch-inspect-ai.sh
#
# Reverts: `mv compose.py.auspex-orig compose.py` (the original file is
# preserved on first patch).

set -euo pipefail

VENV="${VENV:-/data/rigrun/auspex/bench/inspect/venv}"
COMPOSE_FILE="${VENV}/lib/python3.12/site-packages/inspect_ai/util/_sandbox/docker/compose.py"
export COMPOSE_FILE

if [ ! -f "$COMPOSE_FILE" ]; then
    echo "ERROR: compose.py not found at $COMPOSE_FILE" >&2
    exit 1
fi

if grep -q "AUSPEX_TIMEOUT_FLOOR_APPLIED" "$COMPOSE_FILE"; then
    echo "patch already applied (AUSPEX_TIMEOUT_FLOOR_APPLIED marker present)"
    exit 0
fi

# Backup the original once.
[ -f "${COMPOSE_FILE}.auspex-orig" ] || cp "$COMPOSE_FILE" "${COMPOSE_FILE}.auspex-orig"

python3 - <<'PYEOF'
import os, sys

path = os.environ["COMPOSE_FILE"]
src = open(path).read()
old = """    # align global wait timeout to maximum healthcheck timeout
    up_command.extend(["--wait-timeout", str(timeout + 1)])"""
new = """    # AUSPEX_TIMEOUT_FLOOR_APPLIED: enforce minimum compose-up timeout via env
    # var INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR (default 600s).
    # Upstream issue: short healthcheck-derived timeouts fail on slow image starts.
    import os as _auspex_os
    _auspex_floor = int(_auspex_os.environ.get("INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR", "600"))
    timeout = max(timeout, _auspex_floor)
    up_command.extend(["--wait-timeout", str(timeout + 1)])"""

if old not in src:
    print("ERROR: anchor block not found -- inspect-ai version drift?", file=sys.stderr)
    sys.exit(1)

open(path, "w").write(src.replace(old, new, 1))
print(f"patched {path}")
PYEOF

echo "verification:"
grep -n "AUSPEX_TIMEOUT_FLOOR_APPLIED\|wait-timeout" "$COMPOSE_FILE" | head -5
