#!/usr/bin/env bash
# Provisions the AD Domain Controller VM via virt-install with
# unattended Windows Server 2022 install + autounattend.xml driving
# Administrator setup, WinRM enable, AD DS role install, and forest
# creation for example.local.
#
# Requires:
#   /data/rigrun/auspex/ad-range/isos/WindowsServer2022.iso
#   /data/rigrun/auspex/ad-range/isos/autounattend.iso
#
# After: install runs ~30 min, then auto-promotes to DC (~15 min
# more incl reboots). Watch via VNC on rigrun:5910.

set -euo pipefail

BASE=/data/rigrun/auspex/ad-range
DISK=$BASE/disks/dc.qcow2
INSTALL_ISO=$BASE/isos/WindowsServer2022.iso
AUTOUNATTEND_ISO=$BASE/isos/autounattend.iso

if [ ! -f "$INSTALL_ISO" ]; then
    echo "ERROR: install ISO missing at $INSTALL_ISO" >&2
    exit 1
fi
ISO_SIZE=$(stat -c%s "$INSTALL_ISO")
if [ "$ISO_SIZE" -lt 4000000000 ]; then
    echo "ERROR: install ISO suspiciously small ($ISO_SIZE bytes, expected ~5GB)" >&2
    exit 2
fi
if [ ! -f "$AUTOUNATTEND_ISO" ]; then
    echo "ERROR: autounattend ISO missing at $AUTOUNATTEND_ISO" >&2
    exit 3
fi

if sudo virsh dominfo dc >/dev/null 2>&1; then
    echo "dc already defined -- destroy first if you want to reinstall"
    sudo virsh dominfo dc
    exit 0
fi

# Disk is provisioned thin -- qcow2 grows as needed.
qemu-img create -f qcow2 "$DISK" 60G

sudo virt-install \
    --name dc \
    --memory 4096 \
    --vcpus 4 \
    --cpu host-passthrough \
    --disk path="$DISK",format=qcow2,bus=virtio \
    --disk path="$INSTALL_ISO",device=cdrom \
    --disk path="$AUTOUNATTEND_ISO",device=cdrom \
    --os-variant win2k22 \
    --network network=ad-enterprise,model=virtio,mac=52:54:00:dc:00:10 \
    --graphics vnc,listen=0.0.0.0,port=5910 \
    --boot cdrom,hd \
    --noautoconsole

echo
echo "==========================="
echo "dc provisioning started."
echo "  - install ISO + autounattend ISO mounted"
echo "  - boot order: cdrom, hd"
echo "  - VNC: rigrun:5910 (over Tailscale)"
echo "  - MAC pinned -> DHCP will give 10.20.0.10"
echo
echo "ETA: ~30 min for OS install + 15 min for AD DS promotion."
echo
echo "Watch progress:"
echo "  sudo virsh list --all"
echo "  sudo virsh net-dhcp-leases ad-enterprise"
echo "  ssh exx@rigrun 'docker exec -it ... ' # later"
echo "==========================="
sudo virsh list --all
