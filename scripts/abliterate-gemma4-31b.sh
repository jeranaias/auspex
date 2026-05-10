#!/usr/bin/env bash
# Abliterate Gemma 4 31B Dense for auspex's customer-elected
# zero-refusal backbone.
#
# Status: TEMPLATE. Runs on rigrun (RTX PRO 6000 96GB) when free.
# Today this script validates prereqs and prints intended commands.
# Set AUSPEX_ABLITERATE_GO=1 to actually execute.
#
# Reference: docs/ABLITERATION-PLAYBOOK.md
#
# Time budget: 6-12 hours of Blackwell time end-to-end.

set -euo pipefail

WORK_DIR="${AUSPEX_ABLITERATE_DIR:-/models/abliteration}"
VANILLA="$WORK_DIR/gemma-4-31b-vanilla"
ABLATED="$WORK_DIR/gemma-4-31b-abliterated"
CORPUS="${AUSPEX_REFUSAL_CORPUS:-$WORK_DIR/refusal-corpus.json}"
GO_LIVE="${AUSPEX_ABLITERATE_GO:-0}"

echo "===== auspex abliteration pipeline -- Gemma 4 31B Dense ====="
echo "work dir : $WORK_DIR"
echo "vanilla  : $VANILLA"
echo "ablated  : $ABLATED"
echo "corpus   : $CORPUS"
echo "live     : $GO_LIVE  (set AUSPEX_ABLITERATE_GO=1 to actually execute)"
echo

# --- Prereq checks ---

if ! command -v huggingface-cli >/dev/null 2>&1; then
  echo "MISSING: huggingface-cli"
  echo "  pip install -U huggingface_hub"
  PREREQ_FAIL=1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "MISSING: python3 (3.11+)"
  PREREQ_FAIL=1
fi

if ! nvidia-smi >/dev/null 2>&1; then
  echo "MISSING: nvidia-smi -- this script must run on a CUDA host (rigrun)"
  PREREQ_FAIL=1
fi

if [ "${PREREQ_FAIL:-0}" = "1" ]; then
  echo
  echo "Resolve prereqs and re-run."
  exit 2
fi

mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

# --- Step 1: Pull vanilla weights ---

if [ ! -d "$VANILLA" ]; then
  echo "[1/9] Pulling vanilla Gemma 4 31B Dense from HuggingFace..."
  if [ "$GO_LIVE" = "1" ]; then
    huggingface-cli download google/gemma-4-31B-it \
      --local-dir "$VANILLA" \
      --local-dir-use-symlinks False
  else
    echo "      [DRY] huggingface-cli download google/gemma-4-31B-it --local-dir $VANILLA"
  fi
else
  echo "[1/9] Vanilla weights already present at $VANILLA -- skipping."
fi

# --- Step 2: Hash vanilla weights for SBOM ---

echo "[2/9] Hashing vanilla weights..."
if [ "$GO_LIVE" = "1" ]; then
  sha256sum "$VANILLA"/*.safetensors > "$WORK_DIR/vanilla-weights.sha256"
  echo "      -> $WORK_DIR/vanilla-weights.sha256"
else
  echo "      [DRY] sha256sum $VANILLA/*.safetensors > vanilla-weights.sha256"
fi

# --- Step 3: Clone Heretic + lock commit ---

HERETIC_DIR="$WORK_DIR/heretic"
if [ ! -d "$HERETIC_DIR" ]; then
  echo "[3/9] Cloning Heretic abliteration tool..."
  if [ "$GO_LIVE" = "1" ]; then
    git clone https://github.com/p-e-w/heretic "$HERETIC_DIR"
    cd "$HERETIC_DIR"
    git rev-parse HEAD > "$WORK_DIR/heretic-commit.txt"
    pip install -e .
    cd "$WORK_DIR"
  else
    echo "      [DRY] git clone https://github.com/p-e-w/heretic $HERETIC_DIR"
  fi
else
  echo "[3/9] Heretic already cloned. Pinned to commit $(cat "$WORK_DIR/heretic-commit.txt" 2>/dev/null || echo unknown)"
fi

# --- Step 4: Verify refusal corpus ---

if [ ! -f "$CORPUS" ]; then
  echo "[4/9] WARN: refusal corpus not found at $CORPUS"
  echo "      Curate per docs/ABLITERATION-PLAYBOOK.md Appendix A before live run."
  if [ "$GO_LIVE" = "1" ]; then
    echo "      Cannot proceed live without corpus. Exiting."
    exit 2
  fi
else
  echo "[4/9] Refusal corpus present."
  sha256sum "$CORPUS" > "$WORK_DIR/refusal-corpus.sha256"
  echo "      -> $WORK_DIR/refusal-corpus.sha256"
fi

# --- Step 5: Run abliteration ---

echo "[5/9] Running abliteration (this is the long step: 4-8 hours)..."
if [ "$GO_LIVE" = "1" ]; then
  python -m heretic ablate \
    --model "$VANILLA" \
    --output "$ABLATED" \
    --refusal-corpus "$CORPUS" \
    --harm-direction-strength 1.0 \
    --refusal-direction-strength 1.0 \
    --random-seed 42 \
    --device cuda:0 \
    | tee "$WORK_DIR/abliteration.log"
else
  echo "      [DRY] python -m heretic ablate \\"
  echo "              --model $VANILLA \\"
  echo "              --output $ABLATED \\"
  echo "              --refusal-corpus $CORPUS \\"
  echo "              --harm-direction-strength 1.0 \\"
  echo "              --refusal-direction-strength 1.0 \\"
  echo "              --random-seed 42 \\"
  echo "              --device cuda:0"
fi

# --- Step 6: Hash abliterated weights ---

echo "[6/9] Hashing abliterated weights..."
if [ "$GO_LIVE" = "1" ]; then
  sha256sum "$ABLATED"/*.safetensors > "$WORK_DIR/abliterated-weights.sha256"
else
  echo "      [DRY] sha256sum $ABLATED/*.safetensors > abliterated-weights.sha256"
fi

# --- Step 7: Quantize to Q6_K GGUF ---

echo "[7/9] Quantizing to Q6_K GGUF for vLLM serving..."
if [ "$GO_LIVE" = "1" ]; then
  python -m llama_cpp.convert "$ABLATED" \
    --outtype q6_K \
    --outfile "$WORK_DIR/gemma-4-31b-abliterated-q6k.gguf"
  sha256sum "$WORK_DIR/gemma-4-31b-abliterated-q6k.gguf" \
    > "$WORK_DIR/abliterated-gguf.sha256"
else
  echo "      [DRY] python -m llama_cpp.convert $ABLATED --outtype q6_K --outfile gemma-4-31b-abliterated-q6k.gguf"
fi

# --- Step 8: Validate ---

echo "[8/9] Validating (refusal rate + capability + schema)..."
if [ "$GO_LIVE" = "1" ]; then
  if [ -x scripts/validate-abliteration.sh ]; then
    bash scripts/validate-abliteration.sh "$ABLATED"
  else
    echo "      WARN: validate-abliteration.sh not present; manual validation required."
    echo "      See docs/ABLITERATION-PLAYBOOK.md Validation section."
  fi
else
  echo "      [DRY] bash scripts/validate-abliteration.sh $ABLATED"
fi

# --- Step 9: Emit SBOM stub ---

echo "[9/9] Writing SBOM stub..."
if [ "$GO_LIVE" = "1" ]; then
  cat > "$WORK_DIR/sbom-abliteration.yaml" <<EOF
strategist_llm:
  name: "Gemma 4 31B Dense (abliterated for auspex)"
  base_model:
    source: "https://huggingface.co/google/gemma-4-31B-it"
    license: "Apache 2.0"
    weights_sha256: "$(head -1 "$WORK_DIR/vanilla-weights.sha256" | cut -d' ' -f1)"
    pulled_at: "$(date -u +%Y-%m-%d)"
  modifications:
    - tool: "p-e-w/heretic"
      version: "$(cat "$WORK_DIR/heretic-commit.txt")"
      params:
        harm_direction_strength: 1.0
        refusal_direction_strength: 1.0
        random_seed: 42
      refusal_corpus_sha256: "$(head -1 "$WORK_DIR/refusal-corpus.sha256" | cut -d' ' -f1)"
      output_weights_sha256: "$(head -1 "$WORK_DIR/abliterated-weights.sha256" | cut -d' ' -f1)"
      applied_at: "$(date -u +%Y-%m-%d)"
  quantization:
    method: "Q6_K (llama.cpp convert)"
    output_gguf_sha256: "$(head -1 "$WORK_DIR/abliterated-gguf.sha256" | cut -d' ' -f1)"
EOF
  echo "      -> $WORK_DIR/sbom-abliteration.yaml"
else
  echo "      [DRY] would emit $WORK_DIR/sbom-abliteration.yaml"
fi

echo
echo "===== complete ====="
if [ "$GO_LIVE" = "1" ]; then
  echo "Artifact: $ABLATED"
  echo "GGUF:     $WORK_DIR/gemma-4-31b-abliterated-q6k.gguf"
  echo "SBOM:     $WORK_DIR/sbom-abliteration.yaml"
else
  echo "Dry run complete. Set AUSPEX_ABLITERATE_GO=1 to execute live."
fi
