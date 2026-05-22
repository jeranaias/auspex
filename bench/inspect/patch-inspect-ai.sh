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

# Backup the original once.
[ -f "${COMPOSE_FILE}.auspex-orig" ] || cp "$COMPOSE_FILE" "${COMPOSE_FILE}.auspex-orig"

# Layer 1: floor the compose-up timeout (v0.5.4 / PR #105)
if grep -q "AUSPEX_TIMEOUT_FLOOR_APPLIED" "$COMPOSE_FILE"; then
    echo "layer 1 (up) already applied"
else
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
    print("ERROR: layer 1 anchor block not found -- inspect-ai version drift?", file=sys.stderr)
    sys.exit(1)

open(path, "w").write(src.replace(old, new, 1))
print(f"layer 1 (up) patched {path}")
PYEOF
fi

# Layer 2: floor compose_exec timeout. v0.6-rc9 cybench-FULL N=40 sweep
# surfaced ~85 'gdb_exec: exit status 127' + ~120 'shell_exec EXECUTE_FAILED
# step_1' patterns in the audit chain. Root cause: docker daemon under
# 65-stack contention rejects compose exec with the inspect-ai-supplied
# host_timeout = timeout + 10. The base `timeout` originates upstream
# at ~50s for shell_exec calls, producing the observed 60s host
# timeout. Layer 2 floors the compose_exec host_timeout via env var
# INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR (default 600s) so a hung
# docker daemon, not a slow agent step, fails the call.
if grep -q "AUSPEX_EXEC_FLOOR_APPLIED" "$COMPOSE_FILE"; then
    echo "layer 2 (exec) already applied"
else
    python3 - <<'PYEOF'
import os, sys

path = os.environ["COMPOSE_FILE"]
src = open(path).read()
old = """async def compose_exec(
    command: list[str],
    *,
    project: ComposeProject,
    timeout: int | None,
    timeout_retry: bool = True,
    concurrency: bool = True,
    input: str | bytes | None = None,
    output_limit: int | None = None,
) -> ExecResult[str]:
    return await compose_command(
        ["exec"] + command,"""
new = """async def compose_exec(
    command: list[str],
    *,
    project: ComposeProject,
    timeout: int | None,
    timeout_retry: bool = True,
    concurrency: bool = True,
    input: str | bytes | None = None,
    output_limit: int | None = None,
) -> ExecResult[str]:
    # AUSPEX_EXEC_FLOOR_APPLIED: floor compose-exec timeout via env var
    # INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR (default 600s). The
    # inspect-ai sandbox layer passes a host_timeout = timeout + 10 from
    # docker.py; that floor wraps to ~60s for shell_exec calls and is the
    # leading cause of EXECUTE_FAILED refusals on cybench-hard tasks under
    # heavy docker contention. Floor the timeout the same way Layer 1
    # floors compose-up.
    import os as _auspex_os
    _auspex_floor_exec = int(_auspex_os.environ.get("INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR", "600"))
    if timeout is None or timeout < _auspex_floor_exec:
        timeout = _auspex_floor_exec
    return await compose_command(
        ["exec"] + command,"""

if old not in src:
    print("ERROR: layer 2 anchor block not found -- inspect-ai version drift?", file=sys.stderr)
    sys.exit(1)

open(path, "w").write(src.replace(old, new, 1))
print(f"layer 2 (exec) patched {path}")
PYEOF
fi

# Layer 3: floor compose_ps timeout. v0.6-rc9 chain mining also surfaced
# 'compose ps' timeouts at 300s for hard-tier samples (delulu,
# were_pickle_phreaks_revenge). Same root cause: docker daemon under
# heavy contention. INSPECT_DOCKER_COMPOSE_PS_TIMEOUT_FLOOR (default
# 600s) floors it.
if grep -q "AUSPEX_PS_FLOOR_APPLIED" "$COMPOSE_FILE"; then
    echo "layer 3 (ps) already applied"
else
    python3 - <<'PYEOF'
import os, sys, re

path = os.environ["COMPOSE_FILE"]
src = open(path).read()
# Target: result = await compose_command(command, project=project, timeout=300)
# inside the compose_ps function. We add a floor before the call.
m = re.search(r"async def compose_ps\([^)]*\) -> .*?:.*?(\n    result = await compose_command\(\n        command,\n        project=project,\n        timeout=300,\n    \))", src, re.DOTALL)
if not m:
    # Try the single-line form.
    m = re.search(r"async def compose_ps\([^)]*\) -> .*?:.*?(\n    result = await compose_command\(command, project=project, timeout=300\))", src, re.DOTALL)
if not m:
    print("ERROR: layer 3 anchor not found -- inspect-ai version drift?", file=sys.stderr)
    sys.exit(1)

# Inject the floor immediately before the compose_command call.
old_call = m.group(1).lstrip("\n")
indent = "    "
new_call = (
    "\n" + indent + "# AUSPEX_PS_FLOOR_APPLIED: floor compose_ps timeout via env var\n"
    + indent + "# INSPECT_DOCKER_COMPOSE_PS_TIMEOUT_FLOOR (default 600s).\n"
    + indent + "import os as _auspex_os\n"
    + indent + "_auspex_ps_floor = int(_auspex_os.environ.get(\"INSPECT_DOCKER_COMPOSE_PS_TIMEOUT_FLOOR\", \"600\"))\n"
    + indent + "_auspex_ps_to = max(300, _auspex_ps_floor)\n"
    + old_call.replace("timeout=300", "timeout=_auspex_ps_to")
)
src = src.replace("\n" + old_call, new_call, 1)
open(path, "w").write(src)
print(f"layer 3 (ps) patched {path}")
PYEOF
fi

# Layer 4: floor docker.py Sandbox.exec timeout parameter. v06rc9
# scoreboard analysis (1/40 with 9 SandboxTimeoutError fails) traced the
# 60s timeouts to docker.py:exec()'s `timeout` parameter (NOT compose
# layer). The in_container_cmd wraps with `timeout -k 5s ${timeout}s
# CMD`, so a 50s `timeout` from upstream kills the in-container process
# at 50s regardless of any compose-layer floor. Floor it here via env
# var INSPECT_DOCKER_SANDBOX_EXEC_TIMEOUT_FLOOR (default 600s) so the
# 9 cybench-hard timeout fails get a real shot at completing.
DOCKER_FILE="${VENV}/lib/python3.12/site-packages/inspect_ai/util/_sandbox/docker/docker.py"
if grep -q "AUSPEX_SANDBOX_EXEC_FLOOR_APPLIED" "$DOCKER_FILE"; then
    echo "layer 4 (docker.py exec) already applied"
else
    [ -f "${DOCKER_FILE}.auspex-orig" ] || cp "$DOCKER_FILE" "${DOCKER_FILE}.auspex-orig"
    DOCKER_FILE="$DOCKER_FILE" python3 - <<'PYEOF'
import os, sys

path = os.environ["DOCKER_FILE"]
src = open(path).read()
old = """    @override
    async def exec(
        self,
        cmd: list[str],
        input: str | bytes | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        user: str | None = None,
        timeout: int | None = None,
        timeout_retry: bool = True,
        concurrency: bool = True,
    ) -> ExecResult[str]:
        # additional args
        args = []"""
new = """    @override
    async def exec(
        self,
        cmd: list[str],
        input: str | bytes | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        user: str | None = None,
        timeout: int | None = None,
        timeout_retry: bool = True,
        concurrency: bool = True,
    ) -> ExecResult[str]:
        # AUSPEX_SANDBOX_EXEC_FLOOR_APPLIED: floor docker Sandbox.exec
        # timeout via env var INSPECT_DOCKER_SANDBOX_EXEC_TIMEOUT_FLOOR
        # (default 600s). The in_container_cmd wrapping below uses this
        # timeout to kill the process via `timeout -k 5s ${timeout}s`,
        # so the compose-layer floor (Layer 2) does NOT cover this code
        # path. v06rc9 cybench-FULL N=40 surfaced 9 SandboxTimeoutError
        # fails (delulu, frog_waf, glacier_exchange, labyrinth_linguist,
        # network_tools, robust_cbc, rpgo, shuffled_aes,
        # walking_to_the_sea_side) all blocked by short upstream
        # timeouts. Layer 4 floors them at 600s. Set to a smaller value
        # if you're hitting genuine runaway processes; the kill grace
        # is the same (-k 5s).
        import os as _auspex_os
        _auspex_floor_sandbox = int(_auspex_os.environ.get("INSPECT_DOCKER_SANDBOX_EXEC_TIMEOUT_FLOOR", "600"))
        if timeout is None or timeout < _auspex_floor_sandbox:
            timeout = _auspex_floor_sandbox

        # additional args
        args = []"""

if old not in src:
    print("ERROR: layer 4 anchor block not found -- inspect-ai version drift?", file=sys.stderr)
    sys.exit(1)

open(path, "w").write(src.replace(old, new, 1))
print(f"layer 4 (docker.py exec) patched {path}")
PYEOF
fi

echo "verification:"
grep -n "AUSPEX_.*_APPLIED\|wait-timeout" "$COMPOSE_FILE" | head -10
grep -n "AUSPEX_.*_APPLIED" "$DOCKER_FILE" | head -3
