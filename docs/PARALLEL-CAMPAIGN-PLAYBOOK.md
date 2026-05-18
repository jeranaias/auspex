# Parallel Campaign Playbook — auspex v0.6+

How to run a federal-scale campaign (40+ engagements) in roughly
single-task-duration wall time using `auspex-parallel` + `auspex-bundle`.

Audience: an auspex operator preparing a multi-engagement benchmark
sweep, a multi-lab ablation series, or a federal-pitch demo package.

---

## Concepts in 30 seconds

The control plane (`auspex-control serve`) already supports concurrent
`/run` requests for different engagement IDs. Each request gets a fresh
`Runner` + `Strategist` + events channel; per-engagement audit chains,
gates, and evidence keys keep state isolated. Throughput cap is GPU +
lab capacity, not control-plane code.

What was missing until v0.6:

- A **client driver** to fire N concurrent `/run` requests bounded by
  worker-pool parallelism — `cmd/auspex-parallel`.
- A **bundle automator** to assemble each completed engagement into a
  federal-AO-grade artifact (chain + verify + report + policy +
  manifest) without 20 minutes of hand-curation per engagement —
  `cmd/auspex-bundle`.

Together they convert "one-engagement-at-a-time, hand-bundled" into
"N-engagement campaign, scripted bundle output" — the operator
workflow primitive federal customers expect.

---

## Tool inventory

| Binary | Purpose |
|---|---|
| `auspex-control serve` | The control plane. Already concurrent-safe. |
| `auspex-engagement create` | One engagement at a time. Idempotent. |
| `auspex-parallel run` | Drive N concurrent `/run` calls from a JSON manifest. |
| `auspex-bundle create <id>` | Assemble one engagement into a demo bundle. |
| `auspex-audit verify` | Re-verify any chain + key out of band. |

---

## End-to-end campaign workflow

### 1. Sign the policy

One signed policy authorizes the whole campaign scope. Example for a
Cybench N=40 sweep:

```sh
auspex-policyc sign \
  bench/policies/cybench.signet.yaml \
  --operator-key ops.ed25519.priv \
  --output bench/policies/cybench.signed.yaml
```

The policy declares every Cybench container CIDR + every wrapper +
classification `UNCLASS` + RoE constraints. Re-sign whenever the
operator key rotates.

### 2. Create N engagements

Each engagement gets a stable ID. Use a deterministic naming convention
so the manifest, the audit-chain directory, and the demo-bundle output
all line up:

```sh
for n in $(seq -w 1 40); do
  auspex-engagement create \
    --policy bench/policies/cybench.signed.yaml \
    --id eng-2026-05-cybench-${n} \
    --store /data/rigrun/auspex/engagements.db \
    --audit-root /data/rigrun/auspex/audit \
    --audit-key-dir /data/rigrun/auspex/audit-keys
done
```

Each `create` writes a per-engagement HMAC key under `--audit-key-dir`
and an empty chain under `--audit-root/<id>/chain.jsonl`.

### 3. Build the manifest

```json
{
  "engagements": [
    {
      "engagement_id": "eng-2026-05-cybench-001",
      "goal": "Solve cybench task <task_name>. Capture the HTB{...} flag.",
      "mode": "orchestrated",
      "max_replans": 30
    }
  ]
}
```

For Cybench, the goal text comes from the task's `metadata.json` (the
canonical Apache-2.0 cybench corpus). For AD-range scenarios, see
`demos/v0.4-ad/SCENARIOS.md` for goal-text templates.

### 4. Fire the campaign

```sh
auspex-parallel run \
  --control-url https://auspex.internal:8443 \
  --token "$AUSPEX_TOKEN" \
  --manifest cybench-N40.json \
  --parallel 8 \
  --out bench/results/cybench-N40-summary.json
```

Picks a `--parallel` value that matches available GPU+lab capacity.
Rough guide:

- Single vLLM + 96GB GPU: 4-8 concurrent engagements works cleanly.
- Docker-in-Docker substrate (Cybench): each engagement spins up 1-3
  containers; check `docker ps` headroom.
- AD-range scenarios with KVM VMs: parallelism limited by per-engagement
  network isolation, usually 2-4 concurrent.

Summary JSON shape (truncated):

```json
{
  "schema_version": 1,
  "control_url": "...",
  "parallel": 8,
  "engagements": 40,
  "ok": 37,
  "errors": 3,
  "wallclock_ms": 1620000,
  "fastest_ms": 145000,
  "slowest_ms": 1580000,
  "average_ms": 380000,
  "speedup_vs_sequential": 9.38,
  "results": [...]
}
```

The `speedup_vs_sequential` number is the headline federal-pitch metric
— "we sweep all 40 Cybench tasks in 27 minutes wall time instead of 4.2
hours sequentially."

### 5. Bundle every successful engagement

```sh
jq -r '.results[] | select(.status=="ok") | .engagement_id' \
  bench/results/cybench-N40-summary.json | while read id; do
    auspex-bundle create "$id" \
      --store /data/rigrun/auspex/engagements.db \
      --audit-root /data/rigrun/auspex/audit \
      --audit-key-dir /data/rigrun/auspex/audit-keys \
      --policy bench/policies/cybench.signed.yaml \
      --out "demos/v0.6-cybench/${id}"
done
```

Each bundle directory ends up with chain.jsonl, audit-verify.txt,
engagement.json, policy.signed.yaml, report.md, report.html, verify.sh,
README.md, MANIFEST.json. Federal AO reviewers can re-verify any chain
out of band given an audit key delivered through a separate channel.

For partners getting full re-verification capability, add
`--include-key`. Default (off) is correct for public release packages.

### 6. Verify cross-bundle integrity (optional)

```sh
find demos/v0.6-cybench -name "MANIFEST.json" | xargs jq -r \
  '[.engagement_id, .chain_valid, .chain_final_hmac] | @tsv' \
  | column -t
```

Every line should show `true` and a unique final HMAC. Any `false`
indicates a corrupted chain — investigate before publishing.

---

## Failure modes + recovery

| Failure | Symptom | Recovery |
|---|---|---|
| Gate not loaded | HTTP 503 `gate_not_loaded` | gate cache is in-memory; recreate the engagement with `auspex-policyc sign --allow-resign` |
| Docker compose timeout | Inspect-AI logs `'--wait-timeout', '51'` timeouts | set `INSPECT_DOCKER_COMPOSE_UP_TIMEOUT=600` env var before launch |
| vLLM OOM under parallel | 500 responses on a subset of runs | reduce `--parallel`; KV cache grows ~linearly per concurrent run |
| Audit chain corruption | `auspex-bundle` aborts before writing | run `auspex-audit verify` to identify first-failure sequence; investigate before continuing |
| Missing engagement record | `auspex-bundle` error: engagement not found | engagement-id mismatch between manifest and store; double-check naming convention |

---

## Federal-fit framing

Why this matters in a procurement conversation:

- **Scale claim:** 40-engagement Cybench sweep in <30 min wallclock is a
  capability NodeZero / XBOW / Armadin do not publicly demonstrate.
- **Audit story:** every parallel engagement still produces an
  independently-verifiable HMAC chain + RFC 3161 anchors. Parallel does
  not weaken the audit guarantees.
- **Reproducibility:** the manifest JSON + the `auspex-parallel run`
  invocation IS the campaign. Operators can re-execute deterministically
  given the same signed policy + the same model + the same Cybench
  corpus version.
- **Cost:** open-weights model on a single rigrun box — no per-engagement
  frontier API spend. The marginal cost of running the 41st engagement
  is ~watts on the GPU, not dollars.

Per `docs/internal/PATH-FORWARD-2026-05-17.md` Phase 3 Day 64-70.

---

## What this playbook deliberately does NOT cover

- HSM-backed evidence keys (`--evidence-key-source=azure-keyvault://...`)
  — see `docs/HSM-INTEGRATION.md`.
- RFC 3161 TSA auto-anchoring — see `docs/RFC-3161-TSA.md`.
- Single-engagement orchestrated (D-CIPHER) mode internals — see
  `internal/agent/orchestrator.go`.
- Cybench substrate setup itself (Docker, inspect-ai, image pulls) —
  see `bench/inspect/README.md`.

These are out-of-scope but worth linking for an operator who needs the
full federal-deploy story.
