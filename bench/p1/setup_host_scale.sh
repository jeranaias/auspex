#!/usr/bin/env bash
# One-time HOST tuning for high-concurrency cybench sandboxing. Run in the
# DEPLOY WINDOW (some steps restart dockerd / kill running sandboxes) -- NOT
# while a campaign is live. Idempotent; safe to re-run.
#
# Baked to this box (32 vCPU / 123 GB / cgroup v2 / overlay2). Already present
# here and therefore NOT re-applied: daemon.json default-address-pools carved at
# /24 (~4352 bridge networks -> the ~30-network wall is already gone), conntrack
# 262144, pid_max 4194304. This script closes the remaining gaps.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }

echo "== 1. kernel limits (inotify is the real gap here: default 128) =="
cat > /etc/sysctl.d/99-auspex-scale.conf <<'EOF'
# Each root-UID container shares UID-0's inotify pool; 128 instances exhausts
# fast under dozens of sandboxes. Watches/fds/conntrack/neigh sized for ~50
# concurrent multi-service compose projects.
fs.inotify.max_user_instances = 8192
fs.inotify.max_user_watches   = 524288
fs.file-max                   = 2097152
net.netfilter.nf_conntrack_max = 1048576
net.ipv4.neigh.default.gc_thresh3 = 65536
EOF
sysctl --system >/dev/null
echo "   inotify.max_user_instances now: $(sysctl -n fs.inotify.max_user_instances)"

echo "== 2. dockerd fd limit (systemd drop-in; limits.conf does NOT apply) =="
mkdir -p /etc/systemd/system/docker.service.d
cat > /etc/systemd/system/docker.service.d/limits.conf <<'EOF'
[Service]
LimitNOFILE=1048576
EOF
systemctl daemon-reload

echo "== 3. reap leaked bridge networks + dead sandboxes (315 seen) =="
docker ps -a --format '{{.ID}} {{.Image}}' | awk '/evals-cybench/{print $1}' | xargs -r docker rm -f >/dev/null 2>&1 || true
docker network prune -f >/dev/null 2>&1 || true
echo "   bridge networks now: $(docker network ls | grep -c bridge)"

echo "== 4. restart dockerd to apply fd limit (KILLS running sandboxes) =="
read -r -p "   restart docker now? [y/N] " a; [ "${a:-N}" = "y" ] && systemctl restart docker || echo "   skipped; restart later to apply LimitNOFILE"

echo "== done. Verify: docker info | grep -E 'Cgroup|Storage'; ulimit -n (in a container) =="
