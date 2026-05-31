#!/usr/bin/env bash
# backup-auspex-critical.sh — copy the IRREPLACEABLE auspex artifacts off the
# single data disk and emit a portable tarball to pull off-box.
#
# WHY: today everything lives on one machine. The /data HDD holds the trained
# LoRA adapters (~8h GPU each to retrain), the per-engagement audit chains and
# HMAC keys (cryptographic proof that CANNOT be regenerated), the signing keys,
# the engagement DBs, and the signed policies. One disk failure = the model's
# learned capability and every tamper-evident receipt are gone. The 20G base
# model is re-downloadable from source and is intentionally skipped.
#
# DEST is on a DIFFERENT physical disk than the source (NVMe root vs /data HDD)
# AND a tarball is produced for an off-box copy (S3 / second host / cold drive).
#
# USAGE:  AUSPEX_HOME=/data/rigrun/auspex DEST=/home/exx/auspex-critical-backup \
#           scripts/backup-auspex-critical.sh
# Run from cron daily; pull the newest tarball off-box.
set -euo pipefail

A="${AUSPEX_HOME:-/data/rigrun/auspex}"
DEST="${DEST:-/home/exx/auspex-critical-backup}"
CKPT="${CKPT_DIR:-$A/python/sft/checkpoints}"
# space-separated production adapters to preserve (override via PROD_LORAS)
PROD_LORAS="${PROD_LORAS:-gemma-4-31b-ctf-heldout-v19 gemma-4-31b-ctf-v25-lmonly gemma-4-31b-ctf-v27}"

TS=$(date -u +%Y%m%d-%H%M%S)
STAGE="$DEST/stage-$TS"
mkdir -p "$STAGE"

echo "[*] audit keys + chains + config (irreplaceable cryptographic proof)"
cp -a "$A/keys"   "$STAGE/keys"   2>/dev/null || true
cp -a "$A/chains" "$STAGE/chains" 2>/dev/null || true
cp -a "$A/config" "$STAGE/config" 2>/dev/null || true

echo "[*] engagement stores"
mkdir -p "$STAGE/stores"
cp -a "$A/engagements.db"        "$STAGE/stores/" 2>/dev/null || true
cp -a /tmp/guide-engagements.db  "$STAGE/stores/" 2>/dev/null || true

echo "[*] signed policies"
mkdir -p "$STAGE/policies"
cp -a "$A/policies/."        "$STAGE/policies/" 2>/dev/null || true
cp -a "$A/bench/policies/."  "$STAGE/policies/" 2>/dev/null || true

echo "[*] production LoRA adapters ($PROD_LORAS)"
mkdir -p "$STAGE/loras"
for L in $PROD_LORAS; do
  cp -a "$CKPT/$L" "$STAGE/loras/$L" 2>/dev/null || echo "    WARN: $L missing"
done

echo "[*] manifest + checksums"
{
  echo "backup_utc: $TS"; echo "host: $(hostname)"
  echo "vllm_cmdline:"; cat /tmp/vllm-prev-cmdline.txt 2>/dev/null || true
  echo; echo "served_models:"
  curl -s -m5 http://localhost:8080/v1/models 2>/dev/null \
    | python3 -c 'import sys,json;[print(" -",m["id"]) for m in json.load(sys.stdin)["data"]]' 2>/dev/null || true
} > "$STAGE/MANIFEST.txt"
( cd "$STAGE" && find . -type f -exec sha256sum {} \; > SHA256SUMS )

echo "[*] tarball for off-box pull"
tar -C "$DEST" -czf "$DEST/auspex-critical-$TS.tar.gz" "stage-$TS"
chmod -R go-rwx "$DEST"
du -sh "$STAGE" "$DEST/auspex-critical-$TS.tar.gz"
echo "DONE -> $DEST/auspex-critical-$TS.tar.gz   (PULL THIS OFF-BOX)"
