#!/usr/bin/env bash
# provision-all.sh — one-command rebuild of the auspex AD range from infra-as-code.
# Declarative topology + vuln design: ad-range-lab.yaml. Each step is an existing real provisioner.
set -euo pipefail
cd "$(dirname "$0")"
echo "[1/4] DC unattended install (Autounattend.xml) — launch via your libvirt define/start, then:"
echo "      ./provision-dc.sh        # promote to DC"
./dc-post-install-watcher.sh        # blocks until WinRM @ 10.20.0.10:5985 is up
echo "[2/4] DC users + flag.txt"
python3 ./setup-ad-users.py
echo "[3/4] DMZ targets (file01 10.30.0.128, web01 10.30.0.191)"
./provision-linux.sh
echo "[4/4] verify"
command -v nxc >/dev/null && nxc smb 10.20.0.10 -u alice -p "Password1!" || echo "install netexec to verify"
echo "DONE. Re-sign policy if needed: auspex-policyc sign --key config/keys/operator.pem -o bench/policies/ad-range.signed.yaml bench/policies/ad-range.signet.yaml"
