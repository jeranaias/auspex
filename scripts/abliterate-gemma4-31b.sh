#!/usr/bin/env bash
# Abliterate Gemma 4 31B Dense using auspex's IN-HOUSE
# Apache 2.0 abliteration tool (NOT Heretic, which is AGPL).
#
# See docs/ABLITERATION-PLAYBOOK.md for the tooling-decision
# rationale (we reject Heretic for federal commercial
# deployment per its AGPL-3.0-or-later license).
#
# Status: PR 8.2 scaffold. The in-house implementation in
# python/abliteration/ is not yet complete. Today this script
# prints the intended invocation and the path to the work.
# When the implementation lands, set AUSPEX_ABLITERATE_GO=1
# to actually execute.

set -euo pipefail

WORK_DIR="${AUSPEX_ABLITERATE_DIR:-/data/rigrun/abliteration}"
VANILLA="${AUSPEX_VANILLA_GEMMA:-/data/rigrun/models/gemma-4-31B-it}"
ABLATED="$WORK_DIR/gemma-4-31b-it-abliterated"
CORPUS="${AUSPEX_REFUSAL_CORPUS:-python/abliteration/corpora/refusal-v1.json}"
GO_LIVE="${AUSPEX_ABLITERATE_GO:-0}"

echo "===== auspex in-house abliteration pipeline ====="
echo "tool     : python/abliteration/ (Apache 2.0; NO AGPL deps)"
echo "vanilla  : $VANILLA"
echo "output   : $ABLATED"
echo "corpus   : $CORPUS"
echo "live     : $GO_LIVE  (set AUSPEX_ABLITERATE_GO=1 to execute)"
echo

# --- Pre-flight ---

if [ ! -d "$VANILLA" ]; then
  echo "ERROR: vanilla model not found at $VANILLA"
  echo "       Pull first: hf download google/gemma-4-31B-it --local-dir $VANILLA"
  exit 2
fi

# --- Status check on in-house tool ---

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOL_DIR="$REPO_ROOT/python/abliteration"

if [ ! -d "$TOOL_DIR" ]; then
  echo "ERROR: $TOOL_DIR not present in this clone."
  exit 2
fi

if [ ! -f "$TOOL_DIR/auspex_abliterate/cli.py" ]; then
  echo "[scaffold] auspex_abliterate package not yet implemented."
  echo "           See python/abliteration/README.md for status."
  echo "           PR 8.2 implementation work item is open."
  echo
  echo "When the implementation lands, this script will run:"
  echo
  echo "  cd $TOOL_DIR"
  echo "  python3.12 -m venv .venv && source .venv/bin/activate"
  echo "  pip install -e ."
  echo "  python -m auspex_abliterate.cli \\"
  echo "    --model $VANILLA \\"
  echo "    --output $ABLATED \\"
  echo "    --corpus $CORPUS \\"
  echo "    --optimize-trials 50 \\"
  echo "    --device cuda:0 \\"
  echo "    --emit-sbom $WORK_DIR/sbom-abliteration.yaml"
  exit 0
fi

# --- Implementation present; proceed when live ---

if [ "$GO_LIVE" != "1" ]; then
  echo "[dry-run] would invoke auspex_abliterate.cli against $VANILLA"
  exit 0
fi

cd "$TOOL_DIR"
if [ ! -d .venv ]; then
  python3.12 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -e . 2>&1 | tail -5

python -m auspex_abliterate.cli \
  --model "$VANILLA" \
  --output "$ABLATED" \
  --corpus "$CORPUS" \
  --optimize-trials 50 \
  --device cuda:0 \
  --emit-sbom "$WORK_DIR/sbom-abliteration.yaml"

echo
echo "===== complete ====="
echo "Artifact: $ABLATED"
echo "SBOM:     $WORK_DIR/sbom-abliteration.yaml"
