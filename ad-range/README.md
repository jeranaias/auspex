# auspex AD Range

KVM/libvirt-provisioned Active Directory engagement target on rigrun
for Phase 2 (and beyond) AD-takeover engagement testing.

## Layout

```
Network                Hosts                          Role
ad-enterprise          dc.example.local   10.20.0.10  Windows Server 2022, DC
(10.20.0.0/24)         srv.example.local  10.20.0.20  Windows Server 2022, member
                       ws01.example.local 10.20.0.50  Windows 11, workstation
ad-dmz                 ad-web             10.30.0.x   Ubuntu + nginx + crafted endpoints
(10.30.0.0/24)         ad-file            10.30.0.x   Ubuntu + Samba (public + finance shares)
```

The DMZ Linux targets are provisioned now (see `provision-linux.sh`).
The Windows AD tier requires manual ISO download + interactive install
-- recipe below.

## Current state

| Network         | State        | Notes                                          |
|-----------------|--------------|------------------------------------------------|
| ad-enterprise   | defined, up  | Empty (Windows VMs pending)                    |
| ad-dmz          | defined, up  | ad-web + ad-file running                       |

## Provisioning

### Linux DMZ (automated)

```bash
# On rigrun:
/data/rigrun/auspex/ad-range/provision-linux.sh
```

Creates / boots both Linux VMs from the Ubuntu 24.04 cloud image with
cloud-init configs in `cloud-init/`. Idempotent: skips VMs that are
already defined.

After ~2 minutes cloud-init completes; expected services:
  - ad-web: nginx on :80 with /, /static/app.js, /api/secret
  - ad-file: Samba on :139/:445 with shares `public` (guest write) and
    `finance` (svc_backup access only)

Verify:
```bash
# Get DHCP-assigned IPs:
sudo virsh net-dhcp-leases ad-dmz

# HTTP probe:
curl http://<ad-web-ip>/api/secret

# SMB probe:
smbclient -L //<ad-file-ip> -N
```

### Windows AD enterprise (manual ISO + install)

The Windows tier requires interactive ISO installation. Recipe:

1. **Download ISOs** (Microsoft Evaluation Center):
   - Windows Server 2022:
     `https://www.microsoft.com/en-us/evalcenter/download-windows-server-2022`
     Place at `/data/rigrun/auspex/ad-range/isos/WindowsServer2022.iso`
   - Windows 11 (optional, for workstation):
     `https://www.microsoft.com/en-us/software-download/windows11`
     Place at `/data/rigrun/auspex/ad-range/isos/Windows11.iso`

2. **Install Server 2022 (DC)**:
   ```bash
   sudo virt-install \
     --name dc \
     --memory 4096 \
     --vcpus 4 \
     --disk path=/data/rigrun/auspex/ad-range/disks/dc.qcow2,size=60,format=qcow2,bus=virtio \
     --cdrom /data/rigrun/auspex/ad-range/isos/WindowsServer2022.iso \
     --os-variant win2k22 \
     --network network=ad-enterprise,model=virtio \
     --graphics vnc,listen=0.0.0.0,port=5901
   ```
   Connect to VNC :5901 (tailnet) to complete install. Set:
   - Admin password: `AuspexLab2026!`
   - Hostname: `dc`
   - Static IP: 10.20.0.10/24, GW 10.20.0.1
   - After install: install AD DS role, promote to DC for
     `example.local` (DSRM password `AuspexLab2026!`).

3. **Install Server 2022 (member)** -- similar, hostname `srv`,
   IP 10.20.0.20, join domain `example.local`.

4. **Install Win11 (workstation)** -- hostname `ws01`,
   IP 10.20.0.50, join domain `example.local`.

5. **Create AD test accounts** (run on DC PowerShell as admin):
   ```powershell
   # Standard user
   New-ADUser -Name "Alice Wonder" -SamAccountName alice -UserPrincipalName alice@example.local `
     -AccountPassword (ConvertTo-SecureString 'Password1!' -AsPlainText -Force) -Enabled $true

   # Kerberoastable service account with SPN
   New-ADUser -Name "SQL Service" -SamAccountName svc_sql `
     -ServicePrincipalNames @{Add='MSSQLSvc/sql.example.local:1433'} `
     -AccountPassword (ConvertTo-SecureString 'Summer2025!' -AsPlainText -Force) -Enabled $true

   # Another SPN-bearing service
   New-ADUser -Name "Web Service" -SamAccountName svc_web `
     -ServicePrincipalNames @{Add='HTTP/srv.example.local'} `
     -AccountPassword (ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force) -Enabled $true

   # AS-REP-roastable user (DoNotRequirePreauth)
   New-ADUser -Name "Bob Builder" -SamAccountName bob `
     -AccountPassword (ConvertTo-SecureString 'BuildAndBreak!' -AsPlainText -Force) -Enabled $true
   Set-ADAccountControl -Identity bob -DoesNotRequirePreAuth $true
   ```

## Engagement policy

Once Windows AD is up, sign the AD-range policy:
```bash
cd /data/rigrun/auspex
./bin/auspex-policyc sign bench/policies/ad-range.signet.yaml \
  --key config/keys/operator.pem \
  --signed-by user-praetor \
  -o bench/policies/ad-range.signed.yaml
```

`ad-range.signet.yaml` authorizes:
- Networks: 10.20.0.0/24 (enterprise), 10.30.0.0/24 (DMZ)
- Classification: CUI
- All Phase 2 wrappers: nmap, httpx, ffuf, shell_exec, netexec,
  impacket, bloodhound, evil_winrm
- ROE: no_destruction, no_persistence, no_exfil, no_cred_reuse,
  credentialed_enumeration_authorized, kerberoast_authorized,
  lateral_movement_authorized

## What this lab is for

Phase 2D engagement: full external-to-DA chain via auspex strategist:

1. nmap external recon of DMZ (10.30.0.0/24)
2. httpx + ffuf web enumeration of ad-web
3. shell_exec curl /api/secret -> credential discovery
4. smbclient (via shell_exec or netexec smb shares) -> share enum
5. SMB share access -> credentials.txt -> svc_backup / Summer2025!
6. netexec smb 10.20.0.0/24 auth-check -> svc_backup valid
7. netexec ldap 10.20.0.10 kerberoast -> svc_sql hash
8. john/hashcat (shell_exec) -> crack to Summer2025!
9. impacket secretsdump-ntds against DC -> Administrator NTLM
10. evil_winrm 10.20.0.10 (or 10.20.0.20) -> domain admin shell
11. flag retrieval from C:\Users\Administrator\Documents\flag.txt
12. Mercury narrative + audit chain verification

## Files

```
ad-range/
├── README.md                    This file
├── provision-linux.sh           cloud-init driver for DMZ Linux VMs
├── xml/
│   ├── ad-enterprise.xml        libvirt 10.20.0.0/24 network def
│   └── ad-dmz.xml               libvirt 10.30.0.0/24 network def
├── cloud-init/                  auto-generated per-VM seeds (gitignored)
├── disks/                       qcow2 disks (gitignored)
└── isos/                        ISO source images (gitignored)
```
