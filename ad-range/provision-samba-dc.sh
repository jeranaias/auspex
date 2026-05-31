#!/usr/bin/env bash
# Provisions a samba4-based AD Domain Controller VM on the ad-enterprise
# network. Replaces the Windows Server 2022 DC for the AD takeover demo;
# samba4 in DC mode speaks LDAP/Kerberos/SMB so the auspex wrappers
# (netexec, impacket, bloodhound) work against it.

set -euo pipefail

BASE=/data/rigrun/auspex/ad-range
ISO_DIR=$BASE/isos
DISK_DIR=$BASE/disks
CI_DIR=$BASE/cloud-init
CLOUDIMG=$ISO_DIR/ubuntu-24.04-server-cloudimg-amd64.img

mkdir -p "$DISK_DIR" "$CI_DIR"

SSH_KEY=/home/exx/.ssh/id_ed25519
if [ ! -f "$SSH_KEY" ]; then
    ssh-keygen -t ed25519 -N "" -C "auspex-ad-range-operator" -f "$SSH_KEY"
fi
SSH_PUB=$(cat "${SSH_KEY}.pub")

NAME=dc
DISK=$DISK_DIR/${NAME}.qcow2
SEED=$CI_DIR/${NAME}-seed.iso
META=$CI_DIR/${NAME}-meta.yaml
USER=$CI_DIR/${NAME}-user.yaml

# Destroy any existing dc (Windows attempts).
if sudo virsh dominfo "$NAME" >/dev/null 2>&1; then
    sudo virsh destroy "$NAME" 2>/dev/null || true
    sudo virsh undefine "$NAME" --nvram 2>/dev/null || true
fi
rm -f "$DISK"

# Build disk from cloud image; 30G is plenty for AD DC.
qemu-img create -f qcow2 -F qcow2 -b "$CLOUDIMG" "$DISK" 30G

# Meta-data.
cat > "$META" <<EOF
instance-id: ${NAME}-samba-001
local-hostname: $NAME
EOF

# User-data: replace SSH_PUB placeholder.
sed "s|SSH_PUB_PLACEHOLDER|$SSH_PUB|" \
    /data/rigrun/auspex/ad-range/samba-dc-cloudinit.yaml \
    > "$USER"

# Build cloud-init seed.
cloud-localds "$SEED" "$USER" "$META"

# Boot the VM with pinned MAC for 10.20.0.10 reservation.
sudo virt-install \
    --name "$NAME" \
    --memory 3072 \
    --vcpus 2 \
    --disk path="$DISK",format=qcow2,bus=virtio \
    --disk path="$SEED",device=cdrom \
    --os-variant ubuntu24.04 \
    --network network=ad-enterprise,model=virtio,mac=52:54:00:dc:00:10 \
    --graphics none \
    --import \
    --noautoconsole \
    --noreboot

sudo virsh start "$NAME"
echo "[$NAME] provisioning -- samba-ad-dc setup runs via cloud-init"
echo "ETA: ~5-10 min for first boot + apt install + samba-tool provision"
echo
sudo virsh list --all
