# Runbook — Backup, Recovery, and the Capability Canary

Status: living document. Owner: operator. Covers the two operational gaps that
can quietly kill auspex: (A) everything lives on one machine with no second
copy, and (B) nothing tests that the agent can still capture a flag, so a
capability regression can ship undetected.

---

## A. What is irreplaceable vs reproducible

| Artifact | Location (rigrun) | If lost |
| --- | --- | --- |
| Per-engagement **audit chains** | `/data/rigrun/auspex/chains/<id>/chain.jsonl` | **Irreplaceable** — cryptographic proof, cannot regenerate |
| Per-engagement **HMAC keys** | `/data/rigrun/auspex/keys/<id>.hex` | **Irreplaceable** — without them chains can't be verified |
| **Signing keys** (operator/approver) | `/data/rigrun/auspex/config/keys/` | **Irreplaceable** — re-keying invalidates all prior signatures |
| **Engagement DBs** | `/data/rigrun/auspex/engagements.db`, `/tmp/guide-engagements.db` | **Irreplaceable** — engagement state |
| **Trained LoRA adapters** | `/data/rigrun/auspex/python/sft/checkpoints/<name>` | Expensive — ~8h GPU each to retrain from corpus |
| Signed policies | `/data/rigrun/auspex/{policies,bench/policies}` | Re-signable if operator key survives |
| Base model (NVFP4 Gemma 4 31B) | `/data/rigrun/models/…` | Re-downloadable (~20G) |
| Go binaries | build artifacts | `go build ./...` |

`/data` is the 19 TB HDD (`sda1`); `/` is the NVMe. They are **different physical
disks** but **a single machine**. The backup below puts a copy on the NVMe AND
emits a tarball to pull fully off-box.

## A.1 Backup (run daily via cron)

```bash
AUSPEX_HOME=/data/rigrun/auspex DEST=/home/exx/auspex-critical-backup \
  scripts/backup-auspex-critical.sh
# then pull the newest tarball off the box:
scp exx@rigrun:/home/exx/auspex-critical-backup/auspex-critical-*.tar.gz <offbox>/
```

Cron example (02:00 UTC daily, keep 7 days):
```
0 2 * * * /home/exx/auspex/scripts/backup-auspex-critical.sh >> /var/log/auspex-backup.log 2>&1
0 3 * * * find /home/exx/auspex-critical-backup -name 'auspex-critical-*.tar.gz' -mtime +7 -delete
```

## A.2 Restore / stand up on a fresh box

1. Install vLLM + download base model to `/data/rigrun/models/…`.
2. Untar the backup; restore `chains/`, `keys/`, `config/`, `stores/`,
   `policies/`, and `loras/` to the paths in the table above.
3. Start vLLM with the adapter list from `MANIFEST.txt` (`vllm_cmdline`).
   For AD work the served model must include `gemma-4-31b-ctf-heldout-v19`.

   **vLLM (re)start — TESTED procedure (learned the hard way 2026-05-30).**
   The full NVFP4 production cmdline is saved at `/tmp/vllm-nvfp4-cmdline.txt`.
   Three rules, or the restart silently fails:
   - Launch with a **direct inline `setsid`**, NOT `setsid bash -c "$(cat file)"`
     and NOT `setsid /path/script.sh` — those silently produce no process /
     empty log under non-interactive SSH. The working form:
     ```bash
     cd /data/rigrun/auspex
     setsid /opt/rigrun-vllm/bin/python3 /opt/rigrun-vllm/bin/vllm serve <model> \
        ...all flags... --lora-modules a=... b=... \
        < /dev/null > /data/rigrun/vllm.log 2>&1 &
     ```
   - **Do NOT `pkill vllm` while it is loading.** A 31B + 3 LoRA adapters +
     CUDA-graph capture takes **~135 s** to reach a live `/v1/models`. Killing
     mid-load (e.g. a `pkill` at the top of your next diagnostic command)
     restarts the clock — this caused ~5 failed restore attempts.
   - After launch, **wait without interference** and verify:
     `/v1/models` returns **4 ids** (base + v25 + v27 + v19) and
     `nvidia-smi` shows **~90 GB** used. GPU ~18 MB = not loaded yet (or died).
4. Start `auspex-control serve` pointing `--store`, `--audit-root`,
   `--audit-key-dir`, `--operator-pubkey`, `--approver-keys`, `--auth-tokens`
   at the restored paths.
5. Verify integrity: `auspex-audit verify <chain> --key <id>.hex` → VERIFIED.
6. Run the capability canary (below) to confirm the restored stack still
   captures end-to-end.

---

## B. Capability canary — the regression net CI can't run

CI gates formatting + unit + wrapper-smoke, but **nothing asserts the agent can
still capture a flag**. GitHub Actions cannot (no GPU, no lab), so the canary
runs on the host and gates **before any tag / release / deploy**.

```bash
# easy capture (cybench-class; fast, model-agnostic) — must always PASS
AUTH_TOKEN=<bearer> scripts/capability-canary.sh easy

# AD domain-takeover capture — point AD_ENG at a fresh active AD engagement
AUTH_TOKEN=<bearer> AD_ENG=eng-...-ad-demoN scripts/capability-canary.sh ad

# both
AUTH_TOKEN=<bearer> AD_ENG=eng-...-ad-demoN scripts/capability-canary.sh all
```

Exit 0 = captured; exit 1 = **capability regression — do not tag/release**.

### Known state (2026-05-29)
- `easy` (lootstash): **PASS** on the current binary + served model.
- `ad`: **EXPECTED FAIL** on the current binary — it extracts the domain creds
  then loops on recon instead of authenticating (the stop-and-capitalize
  regression vs the `v0.4.29` binary, which captured). The `ad` canary exists
  precisely to make that regression a red gate; it must go **green** when the
  planner fix lands, and AD capture is validated on a lab we did NOT tune
  against (GOAD) before the capability is claimed general.

### Creating a fresh AD engagement for the `ad` canary
The lab (DC `10.20.0.10`, web `10.30.0.191`, file `10.30.0.128`) is solvable;
breadcrumb `//10.30.0.128/public/README.txt` leaks `svc_sql:Summer2025!`,
which authenticates to `//10.20.0.10/admin-share/flag.txt`. To create an
active engagement scoped to it:
```bash
sed 's/eng-2026-0511-ad-range/eng-$(date +%Y%m%d)-ad-canary/g' \
  /data/rigrun/auspex/bench/policies/ad-range.signed.yaml > /tmp/ad-canary.yaml
auspex-policyc sign /tmp/ad-canary.yaml --key <operator.pem> --signed-by user-praetor \
  --allow-resign -o /tmp/ad-canary.signed.yaml
# POST /v1/engagements {policy_content: <signed>}; then transition draft->authorized->active
```
