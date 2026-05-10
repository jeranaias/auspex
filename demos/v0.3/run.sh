#!/usr/bin/env bash
# auspex v0.3 end-to-end demo orchestrator.
#
# Brings up the synthetic vulnerable lab, runs auspex against it,
# verifies all artifacts, tears down the lab.
#
# This is the v0.3 release-gate proof: every PR 7.x deliverable
# wired together into a single runnable demo.
#
# Usage:
#   bash demos/v0.3/run.sh
#
# Output lands in demos/v0.3/output/run-<UTC-timestamp>/.
# A non-zero exit indicates an assertion failure -- the run logs
# show which assertion did not pass.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

LAB_COMPOSE="demos/lab/docker-compose.yml"
NEED_DOCKER=true

echo "===== auspex v0.3 e2e demo ====="
echo "repo root : $REPO_ROOT"
echo "lab       : $LAB_COMPOSE"
echo

# --- Locate docker (Linux/WSL/macOS PATH or Windows fallback) ---

# Resolve docker. Prefer Windows-native docker.exe when running
# under WSL or Git Bash on Windows, since WSL ships a stub
# `docker` that errors when Docker Desktop's WSL integration is
# off. On Linux/macOS the bare `docker` works fine.
DOCKER=""
for candidate in \
  "/mnt/c/Program Files/Docker/Docker/resources/bin/docker.exe" \
  "/c/Program Files/Docker/Docker/resources/bin/docker.exe" \
  "docker"
do
  if [ -x "$candidate" ] || command -v "$candidate" >/dev/null 2>&1; then
    # Sanity-check: does it actually run?
    if "$candidate" --version >/dev/null 2>&1; then
      DOCKER="$candidate"
      break
    fi
  fi
done

if [ -z "$DOCKER" ]; then
  echo "WARN: no working docker found; lab cannot be brought up."
  echo "      Orchestrator will still run; httpx hits will return empty findings."
  NEED_DOCKER=false
fi

cleanup() {
  if [ "$NEED_DOCKER" = true ]; then
    echo
    echo "[demo] tearing down lab..."
    "$DOCKER" compose -f "$LAB_COMPOSE" down -v 2>/dev/null || true
  fi
}
trap cleanup EXIT

if [ "$NEED_DOCKER" = true ]; then
  echo "[demo] using docker: $DOCKER"
  echo "[demo] bringing up lab..."
  if ! "$DOCKER" compose -f "$LAB_COMPOSE" up -d 2>&1; then
    echo "[demo] WARN: lab bring-up failed (Docker Desktop may be stopped)."
    echo "[demo]       Substrate proof still runs; httpx findings will be empty."
    NEED_DOCKER=false
  fi
else
  echo "[demo] skipping lab bring-up (docker unavailable)"
fi

if [ "$NEED_DOCKER" = true ]; then
  echo "[demo] waiting 8s for lab readiness..."
  sleep 8
fi

# Optional health-check (best-effort; non-fatal if curl absent).
if command -v curl >/dev/null 2>&1; then
  echo -n "[demo] nginx :8080 ... "
  curl -fsS -o /dev/null --max-time 3 http://127.0.0.1:8080/ && echo OK || echo "(no response yet)"
  echo -n "[demo] juice-shop :8081 ... "
  curl -fsS -o /dev/null --max-time 5 http://127.0.0.1:8081/ && echo OK || echo "(still booting)"
fi

# --- Run the Go orchestrator ---

echo
echo "[demo] running auspex orchestrator..."

# Locate go (same fallback pattern as docker for cross-env support).
GO=""
for candidate in \
  "go" \
  "/mnt/c/Program Files/Go/bin/go.exe" \
  "/c/Program Files/Go/bin/go.exe"
do
  if command -v "$candidate" >/dev/null 2>&1 || [ -x "$candidate" ]; then
    if "$candidate" version >/dev/null 2>&1; then
      GO="$candidate"
      break
    fi
  fi
done
if [ -z "$GO" ]; then
  echo "ERROR: no working go found on PATH or at standard Windows install."
  exit 2
fi

"$GO" run ./demos/v0.3/cmd/run/

# Trap fires on exit; lab tears down.
echo
echo "[demo] v0.3 demo complete. inspect demos/v0.3/output/ for artifacts."
