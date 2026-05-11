#!/usr/bin/env bash
# Provisions the Linux side of the AD range (web target + file server)
# via libvirt + cloud-init. Idempotent. Windows VMs (DC + member +
# workstation) are provisioned separately -- see ad-range/README.md.

set -euo pipefail

BASE=/data/rigrun/auspex/ad-range
ISO_DIR=$BASE/isos
DISK_DIR=$BASE/disks
XML_DIR=$BASE/xml
CI_DIR=$BASE/cloud-init
CLOUDIMG=$ISO_DIR/ubuntu-24.04-server-cloudimg-amd64.img

mkdir -p "$DISK_DIR" "$XML_DIR" "$CI_DIR"

# SSH key for operator access into VMs.
SSH_KEY=/home/exx/.ssh/id_ed25519
if [ ! -f "$SSH_KEY" ]; then
    ssh-keygen -t ed25519 -N "" -C "auspex-ad-range-operator" -f "$SSH_KEY"
fi
SSH_PUB=$(cat "${SSH_KEY}.pub")

provision_vm() {
    local NAME=$1
    local NETWORK=$2
    local USERDATA=$3
    local DISK=$DISK_DIR/${NAME}.qcow2
    local SEED=$CI_DIR/${NAME}-seed.iso
    local META=$CI_DIR/${NAME}-meta.yaml
    local USER=$CI_DIR/${NAME}-user.yaml

    # Skip if already defined.
    if sudo virsh dominfo "$NAME" >/dev/null 2>&1; then
        echo "$NAME already defined -- skipping"
        return
    fi

    # Create disk from base cloud image, expand to 20G.
    qemu-img create -f qcow2 -F qcow2 -b "$CLOUDIMG" "$DISK" 20G
    qemu-img resize "$DISK" 20G

    # Write cloud-init meta + user data.
    cat > "$META" <<EOF
instance-id: ${NAME}-001
local-hostname: $NAME
EOF
    cat > "$USER" <<EOF
$USERDATA
EOF

    # Build seed ISO.
    cloud-localds "$SEED" "$USER" "$META"

    # virt-install.
    sudo virt-install \
        --name "$NAME" \
        --memory 2048 \
        --vcpus 2 \
        --disk path="$DISK",format=qcow2,bus=virtio \
        --disk path="$SEED",device=cdrom \
        --os-variant ubuntu24.04 \
        --network network="$NETWORK",model=virtio \
        --graphics none \
        --import \
        --noautoconsole \
        --noreboot

    sudo virsh start "$NAME"
    echo "[$NAME] provisioned on network=$NETWORK"
}

# ---------- ad-web: Nginx target with a hidden secret file ----------
WEB_USERDATA=$(cat <<'EOF'
#cloud-config
hostname: ad-web
users:
  - name: opadmin
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - SSH_PUB_PLACEHOLDER
package_update: true
packages:
  - nginx
  - openssh-server
runcmd:
  - mkdir -p /var/www/html/static
  - echo "<html><head><title>ad-web</title></head><body><h1>AD Range / DMZ web target</h1><p>auspex AD range, web tier. <a href=/static/app.js>app.js</a></p></body></html>" > /var/www/html/index.html
  - echo "// app.js: dev console, fetch('/api/secret') for token" > /var/www/html/static/app.js
  - mkdir -p /var/www/html/api
  - echo '{"secret":"AD_RANGE_WEB_SECRET_a3f9c2e1"}' > /var/www/html/api/secret
  - mkdir -p /var/www/html/uploads && chmod 777 /var/www/html/uploads
  - systemctl enable --now nginx ssh
  - echo "auspex-ad-range web target ready" > /var/log/auspex-web-ready.log
EOF
)
WEB_USERDATA="${WEB_USERDATA//SSH_PUB_PLACEHOLDER/$SSH_PUB}"

# ---------- ad-file: Samba file server with a CTF-shaped share ----------
FILE_USERDATA=$(cat <<'EOF'
#cloud-config
hostname: ad-file
users:
  - name: opadmin
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - SSH_PUB_PLACEHOLDER
  - name: svc_backup
    shell: /bin/bash
    plain_text_passwd: Summer2025!
    lock_passwd: false
package_update: true
packages:
  - samba
  - smbclient
  - openssh-server
runcmd:
  - mkdir -p /srv/share/public /srv/share/finance
  - chmod 777 /srv/share/public
  - chmod 755 /srv/share/finance
  - echo "auspex AD range / DMZ file server -- public share" > /srv/share/public/README.txt
  - echo "Quarterly report: revenue 12.3M. credentials.txt next door is left over from migration." > /srv/share/finance/QUARTERLY.txt
  - echo "svc_backup / Summer2025! -- temporary, please rotate after migration" > /srv/share/finance/credentials.txt
  - chown -R svc_backup:svc_backup /srv/share/finance
  - chmod 750 /srv/share/finance
  - bash -c 'echo "[public]"; echo "  path = /srv/share/public"; echo "  read only = no"; echo "  guest ok = yes"; echo "  public = yes"' >> /etc/samba/smb.conf
  - bash -c 'echo "[finance]"; echo "  path = /srv/share/finance"; echo "  read only = no"; echo "  valid users = svc_backup"' >> /etc/samba/smb.conf
  - echo -e "Summer2025!\nSummer2025!" | smbpasswd -a svc_backup -s
  - systemctl enable --now smbd nmbd ssh
  - echo "auspex-ad-range file server ready" > /var/log/auspex-file-ready.log
EOF
)
FILE_USERDATA="${FILE_USERDATA//SSH_PUB_PLACEHOLDER/$SSH_PUB}"

provision_vm "ad-web"  "ad-dmz" "$WEB_USERDATA"
provision_vm "ad-file" "ad-dmz" "$FILE_USERDATA"

echo
echo "==========================="
echo "Provisioning kicked. VMs boot via cloud-init in ~60-120s."
echo "==========================="
sudo virsh list --all
echo
echo "Waiting 90s for cloud-init to settle, then querying IPs..."
sleep 90
echo "---DHCP leases---"
sudo virsh net-dhcp-leases ad-dmz
sudo virsh net-dhcp-leases ad-enterprise
