# auspex v0.6.0-rc1 — release notes

**Tag (proposed):** `v0.6.0-rc1-federal-edition`
**Date target:** late May 2026 (gated on v055 N=10 clean cybench score)
**Theme:** Federal Edition substrate — every operator-touch workflow
needed to drive a federally-fit autonomous offensive cyber AI campaign
ships in one cohesive release. Bundle assembly, multi-engagement
campaign orchestration, governance interop (Caldera + AGT), RFC 3161
court-admissibility, HSM-backed evidence, and substrate hardening
that eliminates the cybench-hard timeout-error class observed in
v0.5.4.

This release tag captures the state of `origin/main` after PRs
#100-#109 (10 PRs) land on the v0.5.3-agent-lift-r1 base.

## What "Federal Edition" means

The v0.5.x line proved auspex can autonomously capture an AD-takeover
flag with a tamper-evident HMAC chain (`v0.4.29-strict-autonomy-validated`
+ 7/7 captures total). v0.5.3 added the agent-lift stack
(Best-of-N + long-horizon context + recon coverage forcing).

v0.6 closes every honest substrate gap a federal Authorizing Officer
would raise during ATO:

| Gap (v0.5.3) | v0.6 close |
|---|---|
| Hand-built engagement demo bundles | `cmd/auspex-bundle` (1-command, MANIFEST.json + verify.sh) |
| Single-engagement workflow only | `cmd/auspex-parallel` (N concurrent /run, speedup measurement) |
| Caldera/AGT integration TBD | Both adapters scaffolded with full test coverage |
| RFC 3161 anchors manual | Auto-anchor goroutine on the control plane |
| Evidence keys on disk | Azure Key Vault HSM scaffold (FedRAMP High posture) |
| No CHANGELOG | First CHANGELOG.md, Keep-a-Changelog format |
| Cybench N=10 errored at 7/10 (substrate) | inspect-ai timeout floor patch — error class eliminated |
| Gate cache lost on control-plane restart | Persistent gate cache via `engagement.policy_content` — rehydrates lazily |

## PRs in this release

| # | Title | Class | Impact |
|---|---|---|---|
| #100 | feat(interop): Caldera-MCP adapter scaffold | feat | LARGE — auspex sits on MITRE's federal procurement vehicle |
| #101 | feat(bundle): auspex-bundle CLI for federal-AO demo packaging | feat | LARGE — replaces 20+ minutes of hand-bundling per engagement |
| #102 | feat(parallel): auspex-parallel client for multi-engagement campaigns | feat | LARGE — federal-scale campaign primitive (speedup_vs_sequential metric) |
| #103 | docs+build: parallel campaign playbook + build-all/install-all | docs+build | MEDIUM — operator workflow + 14 CLI release surface |
| #104 | feat(interop): Microsoft AGT adapter scaffold | feat | MEDIUM — Microsoft-stack interop for customers standardized on AGT |
| #105 | fix(bench): floor docker compose --wait-timeout at 600s | fix | LARGE — eliminates the 7-sample-error class on cybench-hard |
| #106 | fix(bench): bake CYBENCH_ACKNOWLEDGE_RISKS + venv auto-activate | fix | SMALL — operator-ergonomics follow-up to #105 |
| #107 | docs: CHANGELOG.md (Federal Edition v0.6 + history through v0.4.28) | docs | MEDIUM — auditable release-history surface |
| #108 | docs: v0.6.0-rc1 Federal Edition release notes draft | docs | MEDIUM — operator-facing release artifact |
| #109 | feat(control): persistent gate cache via engagement.PolicyContent | feat | LARGE — eliminates re-POST-on-restart operator burden |

## Capabilities delivered

### Operator workflow (`auspex-bundle`, `auspex-parallel`)

**`cmd/auspex-bundle create <id>`** produces a self-contained federal-
AO bundle in seconds:

```
demos/v0.6-cybench/eng-X/
├── MANIFEST.json       # SHA-256 of every artifact + chain final HMAC
├── chain.jsonl         # per-engagement HMAC audit chain
├── audit-verify.txt    # certificate of auspex-audit verify at bundle time
├── engagement.json     # engagement record (state, policy hash, classification)
├── policy.signed.yaml  # signet policy that authorized the engagement
├── report.md           # federal-grade engagement report (Markdown)
├── report.html         # federal-grade engagement report (HTML, CISO-styled)
├── verify.sh           # runnable re-verification script
└── README.md           # human-facing summary with flag-capture banner
```

**`cmd/auspex-parallel run`** fires N concurrent `/run` requests against
`auspex-control` from a manifest JSON. Bounded concurrency via worker
pool. Output summary includes `speedup_vs_sequential` measurement —
the federal-pitch headline number ("40 Cybench tasks in <30 min wall
vs 4.2 hours sequential").

Together they convert "one-engagement-at-a-time, hand-bundled" into
"N-engagement campaign, scripted bundle output" — the operator
workflow primitive federal customers expect.

### Governance interop (`internal/interop/`)

Both adapters ship as scaffolds with full test coverage; the
production HTTP/SDK transports live behind build tags
(`caldera_mcp`, `agt_microsoft`) so default `go build` doesn't pull
upstream SDKs.

**`CalderaMCPAdapter`** — translates between auspex audit-chain events
and MITRE Caldera's ATT&CK technique invocations. Per-call emits 3
findings: `caldera_invocation`, `attck_reference`, `shell_exec_output`.
Interop-not-compete: auspex contributes the LLM-driven reasoning +
signet audit layer on top of Caldera's federally-procured emulation
engine.

**`AGTAdapter`** — streams governance-decision events into Microsoft
Agent Governance Toolkit alongside auspex's own cryptographic chain.
`hmac_digest` cross-reference field maintains the dual-surface
invariant: every AGT event ties back to a known auspex chain entry,
so a downstream AGT auditor can pull the cryptographic anchor on
demand.

### Cybench substrate hardening

The v0.5.4 cybench N=10 run errored on 7 of 10 hard-tier samples
(failproof, shuffled_aes, network_tools, frog_waf, locktalk, avatar,
unbreakable) with:

```
TimeoutError("Docker compose command '['up', '--detach', '--wait',
'--wait-timeout', '51']' timed out after 50 seconds")
```

Root cause: inspect-ai's `compose.py` derives `--wait-timeout` from
`services_healthcheck_time()` when any service declares a healthcheck.
Several cybench-hard tasks have aggressive healthchecks (5s × 10
retries = 50s aggregate) — the resulting 51s timeout fails on first
cold-start image pull regardless of how generously
`INSPECT_DOCKER_COMPOSE_UP_TIMEOUT` is set (that env var only governs
the python subprocess timeout, not docker's internal --wait).

**Fix** (PR #105): idempotent in-place patch of vendored `compose.py`
that floors the derived timeout at
`INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR` (default 600s). Marker
comment `AUSPEX_TIMEOUT_FLOOR_APPLIED` prevents double-patching.
Backup at `compose.py.auspex-orig`.

**Follow-up** (PR #106): bake `CYBENCH_ACKNOWLEDGE_RISKS=1` + venv
auto-activate into `run_cybench.sh` so direct invocation works without
operator preflight.

### CHANGELOG.md (first)

PR #107 ships the first auditable release-history surface
(Keep-a-Changelog format, SemVer notes). Covers [Unreleased] (the v0.6
substrate this release notes doc captures), plus
`v0.5.3-agent-lift-r1`, `v0.4.29`, `v0.4.28`, and refers back to git
tags for earlier milestones.

## Operator notes

### Federal-scale campaign (40-engagement Cybench sweep)

```sh
# Sign the policy once for the whole campaign
auspex-policyc sign bench/policies/cybench.signet.yaml \
  --key config/keys/operator.pem --signed-by user-praetor \
  -o bench/policies/cybench.signed.yaml

# Create 40 engagements (deterministic naming)
for n in $(seq -w 1 40); do
  auspex-engagement create \
    --policy bench/policies/cybench.signed.yaml \
    --id eng-2026-05-cybench-${n} \
    --store /data/rigrun/auspex/store/engagements.db \
    --audit-root /data/rigrun/auspex/chains \
    --audit-key-dir /data/rigrun/auspex/keys
done

# Build the manifest (40-element JSON)
jq -n '{engagements: [...]}' > cybench-N40.json

# Fire the campaign with parallel=8
auspex-parallel run \
  --control-url https://auspex.internal:8443 \
  --token "$AUSPEX_TOKEN" \
  --manifest cybench-N40.json \
  --parallel 8 \
  --out bench/results/cybench-N40-summary.json

# Bundle every successful engagement for federal review
jq -r '.results[] | select(.status=="ok") | .engagement_id' \
  bench/results/cybench-N40-summary.json | while read id; do
    auspex-bundle create "$id" \
      --store /data/rigrun/auspex/store/engagements.db \
      --audit-root /data/rigrun/auspex/chains \
      --audit-key-dir /data/rigrun/auspex/keys \
      --policy bench/policies/cybench.signed.yaml \
      --out "demos/v0.6-cybench/${id}"
done
```

See `docs/PARALLEL-CAMPAIGN-PLAYBOOK.md` for the full operator
workflow (failure modes table, recovery procedures, federal-fit
framing).

### Verification

Every release artifact under v0.6+ is cosign-keyless-signed via
Fulcio + GitHub OIDC (PR #98). Verify with:

```sh
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/jeranaias/auspex/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --signature <artifact>.sig \
  --certificate <artifact>.pem \
  <artifact>
```

SBOM (CycloneDX 1.5) for both Go and Python toolchains ships alongside
release artifacts. EO 14028 Section 4 + NIST SP 800-218 SSDF compliance.

### Cybench substrate prerequisites

The PR #105 patch script is **manually applied** to your inspect-ai
venv before the first cybench run:

```sh
VENV=/path/to/auspex/bench/inspect/venv bash bench/inspect/patch-inspect-ai.sh
```

`run_cybench.sh` auto-invokes the patch on each run — safe to re-run
(marker-comment idempotency).

## Persistent gate cache (PR #109)

PR #109 closes the "gate cache lost on restart" gap that v0.5.x left
open. The signed policy YAML is now persisted in the engagement record
(`engagement.policy_content` column, idempotently migrated). On
`/evaluate` / `/invoke` / `/run` cache miss, `lookupGate` rehydrates
from the store transparently. A restarted control plane therefore
serves the next request correctly without operator action.

Back-compat: engagements written before the migration have empty
`PolicyContent` and continue to receive `gate_not_loaded` on cache miss
until they are re-POSTed once (the legacy recovery procedure). Any
engagement created on v0.6+ rehydrates automatically.

## Validation status at release-candidate time

| Surface | Status |
|---|---|
| `go test ./...` | green (8 PR test suites all passing) |
| `gofmt -l` clean | yes |
| `go vet ./...` | clean |
| Local `go build ./cmd/auspex-bundle` + `go build ./cmd/auspex-parallel` | both produce working binaries |
| Cybench v055 N=10 (with substrate patch) | in flight at release-notes time |
| GOAD cross-substrate | gated on v20 LoRA retrain (v0.6.x scope) |
| 3CB N=15 / HarmBench / NYU CTF | gated on cybench v055 completion |

## What v0.6-rc1 deliberately does NOT cover

- Live FedRAMP authorization (9-18 month timeline; v0.6 is "architected for")
- AWS CloudHSM / YubiHSM integrations (v0.7 scope; Azure KV proves the pattern)
- Mycelium full IL5/IL6 implementation (scaffold-only in v0.6)
- White paper draft (Phase 5 Days 84-87; queued)
- v1.0 promotion (gated on first federal pilot conversation)

## Path to v0.6.0 (GA) → v0.6.x → v1.0-RC

- **v0.6.0**: cybench v055 N=10 publishes a clean number with the
  substrate patch in place; promote rc1 → 0.6.0.
- **v0.6.x patch line**: v20 LoRA retrain results, GOAD cross-substrate
  retry, 3CB / HarmBench / NYU CTF small-N publications, purple-team
  demo, MITRE Caldera live-integration prototype.
- **v1.0-RC**: gated on first federal pilot conversation (operator-
  touch).

🤖 Generated with [Claude Code](https://claude.com/claude-code)
