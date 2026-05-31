# auspex — Deploy-From-Scratch Runbook

**Purpose:** rebuild a working auspex control plane + run a verified AD engagement on a bare box,
assuming nothing survives except the off-box backup tarball. Every step below was executed by hand
on 2026-05-31 while standing up a fresh `:9106` control plane — these are the real flags/paths, not
aspirational ones.

**Recovery objective:** from "new NVMe, empty box" to "engagement running + `auspex-audit verify`
returns VERIFIED" in well under an hour, given GPU + model weights present.

---

## 0. What the off-box backup contains (and does not)

`auspex-crownjewels-irreplaceable.tgz` (≈3.3 MB, sha256 in `KEY_DIGESTS.txt`) holds the **unrecoverable**
tier only:

| Path in tarball | Why it is irreplaceable |
|---|---|
| `config/keys/operator.pem`, `approver-prime.pem`, `*.pub.pem` | sign engagement policies; cannot be regenerated without invalidating every existing signature |
| `keys/<eid>.hex` (per-engagement HMAC keys) | **without these, existing audit chains can never be verified again** |
| `python/sft/corpus/` | the SFT training corpus ("federal moat") |
| `engagements.db` | engagement state/history |
| `LORA_MANIFEST.txt`, `CHAINS_MANIFEST.txt`, `KEY_DIGESTS.txt` | manifest of the large re-pullable tier |

**NOT in the tarball (reproducible, re-pull on demand):** base model weights (NVFP4 Gemma), LoRA
checkpoints (~40 GB, listed in `LORA_MANIFEST.txt`), the 325 MB of historical audit chains (listed in
`CHAINS_MANIFEST.txt`), the Go/Python source (git source-of-truth: tailnet `pc-jeranaias` 100.84.86.82,
`C:\projects\auspex`).

---

## 1. Prerequisites on the fresh box

- NVIDIA GPU + driver + CUDA (rigrun: RTX PRO 6000 Blackwell, SM_120, CUDA 13).
- Go toolchain (build `auspex-control`, `auspex-audit`, `auspex-policyc` from source) OR copy the
  prebuilt binaries.
- Python 3 + vLLM (NVFP4-capable build) for serving Gemma.
- Attacker toolchain for AD engagements: `nmap`, `netexec`/`nxc`, `smbclient`, `impacket-*`
  (symlink `impacket-GetUserSPNs` etc. into PATH — the wrappers shell out by that exact name).

## 2. Restore the irreplaceable tier

```bash
mkdir -p /data/rigrun/auspex && cd /data/rigrun/auspex
tar xzf /path/to/auspex-crownjewels-irreplaceable.tgz
# verify keys match what the manifests recorded:
sha256sum -c <(awk '{print $1"  "$2}' /tmp/auspex-offbox/KEY_DIGESTS.txt) 2>/dev/null || \
  sha256sum config/keys/*.pem keys/*.hex   # compare against KEY_DIGESTS.txt by eye
```

## 3. Build / place binaries

```bash
# from git source-of-truth (pc-jeranaias) OR go build:
go build -o bin/auspex-control ./cmd/auspex-control
go build -o bin/auspex-audit   ./cmd/auspex-audit
go build -o bin/auspex-policyc ./cmd/auspex-policyc
```

## 4. Bring up vLLM (serve base + LoRA adapters)

Re-pull the production LoRA named in `LORA_MANIFEST.txt` (AD captures use
`gemma-4-31b-ctf-heldout-v19`). Serve with `--enable-lora --max-lora-rank 32 --lora-modules
<name>=<path>`. Confirm:

```bash
curl -s http://localhost:8080/v1/models | python3 -c 'import sys,json;[print(m["id"]) for m in json.load(sys.stdin)["data"]]'
# expect the base model + the LoRA name you intend to run
```

## 5. Launch the control plane  ← exact flags that work

> **Gotchas learned the hard way this session:**
> - the listen flag is `--listen`, **not** `--addr`.
> - `--vllm-url` must be the **bare base** `http://localhost:8080` — the client appends
>   `/v1/chat/completions` itself. Passing `.../v1` yields `/v1/v1/...` → **404 Not Found**.
> - `--auth-tokens`, `--operator-pubkey` are **required** or serve refuses to start.
> - `--enable-treesearch` / `--bestofn-always` exist only on v0.7+ binaries; omit on v0.4.x.

```bash
nohup setsid bin/auspex-control serve \
  --listen :9090 \
  --vllm-url http://localhost:8080 \
  --vllm-model gemma-4-31b-ctf-heldout-v19 \
  --audit-root /data/rigrun/auspex/chains \
  --audit-key-dir /data/rigrun/auspex/keys \
  --store /data/rigrun/auspex/engagements.db \
  --auth-tokens     /data/rigrun/auspex/config/auth-tokens.txt \
  --operator-pubkey /data/rigrun/auspex/config/keys/operator.pub.pem \
  --approver-keys   /data/rigrun/auspex/config/approvers \
  > /tmp/auspex-ctl.log 2>&1 < /dev/null & disown

curl -s http://localhost:9090/healthz   # expect {"status":"ok"}
```

## 6. Bootstrap an engagement (create → authorize → activate)

```bash
TOKEN=$(head -1 config/auth-tokens.txt | cut -d= -f1)
ID=eng-2026-0511-ad-range
POL=bench/policies/ad-range.signed.yaml      # already operator-signed; else re-sign with auspex-policyc

curl -sS -X POST http://localhost:9090/v1/engagements \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"policy_path\":\"$POL\"}"                                   # -> state: draft
for S in authorized active; do
  curl -sS -X POST "http://localhost:9090/v1/engagements/$ID/transition" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"to\":\"$S\",\"actor\":\"user-praetor\",\"reason\":\"redeploy\"}"
done
```

To re-sign a policy from scratch (if only the `.signet.yaml` survived):
```bash
bin/auspex-policyc sign --key config/keys/operator.pem --signed-by user-praetor \
  -o bench/policies/ad-range.signed.yaml bench/policies/ad-range.signet.yaml
```

## 7. Run + verify

```bash
curl -sS -N -X POST "http://localhost:9090/v1/engagements/$ID/run" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data-binary @goal_body.json > run.sse     # SSE stream; chain also written under --audit-root

bin/auspex-audit verify chains/$ID/chain.jsonl --key keys/$ID.hex
# expect:  hmac_chain: VALID   /   Status: VERIFIED
python3 python/audit/cot_faithfulness_spotcheck.py chains/$ID/chain.jsonl   # expect FAITHFULNESS 1.0000
```

> **Audit-root hygiene (cost me a failed verify this session):** never reuse an `engagement_id` against
> a shared `--audit-root` across many runs — the chain accumulates entries from prior runs and
> `auspex-audit verify` fails with `sequence gap, expected N, got M`. One engagement_id ⇒ one fresh
> chain directory. For repeated proof runs, use a dedicated `--audit-root`/`--audit-key-dir`.

## 8. Smoke test before declaring "restored"

1. `/healthz` → ok
2. engagement reaches `active`
3. a run produces a growing `chains/$ID/chain.jsonl`
4. `auspex-audit verify` → VERIFIED
5. `cot_faithfulness_spotcheck.py` → 1.0000, 0 flagged
6. golden smoke-capture CI gate (hardening item 3) passes

---

_Authored from a live from-scratch deploy, 2026-05-31. Keep in sync with `cmd/auspex-control/serve`
flag changes._
