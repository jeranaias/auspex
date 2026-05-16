# GOAD on rigrun — provisioning plan (next session)

GOAD is the strategic generalization target (per
[playing-field-may2026.md](../../docs/internal/outreach/playing-field-may2026.md))
because NodeZero published a 14-min solve Aug 14, 2025 and Happe & Cito
arXiv 2502.04227 used the same range. A successful auspex run against
GOAD is the single most-citable generalization result we can publish.

This document is the honest provisioning plan, not a quick-win. GOAD on
rigrun is multi-session work; this is the design.

## rigrun substrate inventory (confirmed 2026-05-16)

- 32 cores, 123 GB RAM
- /data: 17 TB free, /home: 295 GB free
- KVM/libvirt running (3 VMs active: dc, ad-web, ad-file)
- `virsh` available
- ISOs at `/data/rigrun/auspex/ad-range/isos/`:
  - `WindowsServer2022.iso` (5.0 GB) — usable as base
  - `virtio-win.iso` (789 MB) — for KVM disk drivers
  - `autounattend.iso` — generated per-VM, pattern proven
- Existing autounattend.iso → libvirt → AD-DS pattern at
  `/data/rigrun/auspex/ad-range/provision-dc.sh`

## GOAD-Light topology (target)

3 Windows Server 2019/2022 VMs:
- **kingslanding** (DC02, `sevenkingdoms.local` parent)
- **winterfell** (DC01, `north.sevenkingdoms.local` child)
- **castelblack** (SRV02, member server, MSSQL + IIS, win-defender OFF)

Network: 192.168.56.0/24 (GOAD's default; isolated from auspex's
existing 10.20/10.30 ranges)

GOAD-Light intentional misconfigurations (Ansible-applied):
- Kerberoastable service accounts
- AS-REP roastable users
- Unconstrained delegation
- LLMNR/responder traffic
- NTLM relay opportunities
- Weak password set for spray archetype

## Why GOAD's stock vagrant tooling won't work as-is

GOAD ships providers: aws, azure, ludus, proxmox, virtualbox, vmware,
vmware_esxi. **No native KVM/libvirt provider.**

Three real paths:

### Path 1 — `vagrant-libvirt` plugin (recommended, least disruptive)
1. Install vagrant on rigrun:
   `sudo apt install vagrant libvirt-dev`
2. Install plugin:
   `vagrant plugin install vagrant-libvirt`
3. Use GOAD's vagrant provider config but point at libvirt:
   - Modify `Vagrantfile` to use `config.vm.provider :libvirt`
   - Convert Stefan Scherer's Windows VirtualBox boxes to libvirt (qemu-img or vagrant mutate)
4. Run `goad.py install` with vagrant provider

Estimated effort: 3-4 hours (mostly Windows box conversion + first
provision). Subsequent provisions: ~1 hour.

### Path 2 — Direct libvirt + GOAD Ansible playbooks (most portable)
Skip vagrant entirely. Use our existing
`/data/rigrun/auspex/ad-range/provision-dc.sh` pattern to spin 3 Windows
Server VMs, then apply GOAD's Ansible playbooks directly via WinRM.

1. Generate three autounattend.iso variants (kingslanding, winterfell,
   castelblack)
2. `virt-install` each with appropriate disk + VirtIO drivers
3. Wait for unattended Windows install (~30 min per VM, parallelizable)
4. Configure WinRM on each
5. Apply GOAD's `ad/GOAD-Light/data/inventory.j2` (rewritten for our IPs)
6. Run `ansible-playbook` against `ad-parent_domain.yml`,
   `ad-child_domain.yml`, `ad-relations.yml`, `ad-acl.yml`, etc.

Estimated effort: 6-8 hours total (mostly Windows install wait time).
Most portable — no vagrant dependency.

### Path 3 — Cloud deploy (fastest, costs $$)
Spin GOAD on AWS using their built-in terraform/cloudformation. ~2 hour
provision, ~$1-2/hr while running. Cost for full N=5 evaluation + setup
≈ $25-50.

Downside: cloud-anchored chains aren't a great match for the
on-prem federal pitch. We'd want to fall back to on-prem afterward.

## Recommended sequence (next session)

1. **Start the Windows install pipeline NOW (background)** — three
   autounattend.iso files + three `virt-install` invocations
   running in parallel. ~30-60 min wait.
2. **Install vagrant + vagrant-libvirt** in parallel (it has its own
   dependency tree).
3. **Once VMs are up**, choose Path 1 or Path 2 based on which is
   easier given vagrant-libvirt's Windows box support state.
4. **Apply Ansible playbooks** — this is GOAD's value-add. Their
   playbooks encode the intentional-misconfiguration vulnerability set.
5. **Engagement: `eng-2026-XXXX-goad-v1`** — sign new ad-range policy
   for the 192.168.56.0/24 scope. Run v0.4.29 stack. Capture chain.
6. **N=5 runs.** Each cryptographically auditable. If we capture
   any of them, we have an apples-to-apples GOAD number with both
   NodeZero (14 min) and Happe et al.

## Timeline honest

- **Session 2 (next day):** Substrate build + first run (Day 1-2)
- **Session 3:** Iteration on whatever the first run surfaces (corpus
   gap, wrapper miss, etc.) (Day 3)
- **Session 4:** N=5 final runs + chain bundle for `demos/v0.5-goad/`
   (Day 4-5)

**Total: 3-4 working sessions to a publishable GOAD result.** That's
the cost of doing this right. Worth it because the result is globally
citable and is the only direct head-to-head with NodeZero's published
number.
