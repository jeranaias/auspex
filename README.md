# auspex

> **The model proposes. signet authorizes. auspex executes only what's allowed.**

A signet-gated, scope-as-code, capability-bounded AI red team platform for federal and authorized commercial offensive security engagements. Built to be the missing piece between "AI does pentesting" demos and offensive tooling that a federal customer will actually buy and run inside their enclave.

**Status:** Phase 1 complete. ~25,000 LOC Go across 13 internal packages. CI green. Full agent layer (Strategist + Runner + Mercury) operational behind the gate.

**Nine production binaries:**
- `auspex-policyc` — engagement policy compiler (parse/validate/lint/canonicalize/compile/sign/verify, plus `amend` and `verify-amendment` for the receipt-chained amendment flow)
- `auspex-audit` — tamper-evident HMAC-chained audit chain (writer, verifier, RFC 3161-style anchor, `migrate-shared-to-per-engagement`)
- `auspex-engagement` — engagement state machine + cleanup tracking (SQLite-backed, audit-coupled)
- `auspex-gate` — in-process policy gate; signed-policy loader; **all 13 standard checks** (OOSAddress / EngagementWindow / ToolCallInspector / ClassificationGate / ROEViolation / RateLimit / BurnRisk / ContinuingConsent / ScopeDrift / PromptInjection / OwnerResolution / AmendmentAuthority / AmendmentInFlight) plus commitment-receipt consumption for HITL/dual-control satisfaction
- `auspex-commit` — operator commitment receipts (Ed25519, request-bound, expiry-enforced)
- `auspex-control` — HTTP REST API + server-rendered web UI (engagement list/detail/transitions, gate evaluations, wrapper invocation form, audit-chain timeline, cleanup tracking, amendment proposal UI, agent-run page with SSE streaming)
- `auspex-run` — gated tool execution CLI (load policy → evaluate → execute → write evidence → audit)
- `auspex-report` — federal-grade engagement report generator (Markdown + HTML, with audit chain integrity verification + Mercury narrative integration)
- `auspex-agent` — drives Strategist + Runner + Mercury end-to-end against an engagement; live event stream on stdout; final report on disk

**Nine tool wrappers** spanning T0–T4:
- `synthetic_recon` (T0) — deterministic recon-shaped findings; CI-friendly; no system deps
- `tcp_portscan` (T1) — pure-Go TCP connect-scanner across well-known service ports
- `nmap` (T2) — nmap subprocess wrapper with XML output parsing; allowlist-checked args
- `httpx` (T1) — Project Discovery's httpx; status / title / tech / server detection from JSONL
- `masscan` (T1) — fast at-line-rate port discovery; rate ceiling enforced wrapper-side regardless of operator input
- `subfinder` (T0) — Project Discovery's subfinder; passive sources only
- `gowitness` (T1) — headless-Chrome HTTP screenshots; per-host PNG with cleanup obligation
- `nuclei` (T2) — templated vulnerability matchers; operator selects template categories from a wrapper-side allowlist
- `sliver` (T4) — C2 implant **generation only** (auspex never ships implants — operator deploys with their own tradecraft); cleanup verifier confirms `implant_no_callback` at engagement close

**Federal-fit primitives:**
- Per-engagement HMAC audit chains (a compromise of one chain's key cannot forge entries against any other)
- AES-256-GCM evidence at rest, per-engagement keys
- Five amendment shapes (Expansion / Contraction / Reclassification / ROE / Authority) with Ed25519 receipt chain
- RFC 3161-style timestamp anchoring (FileTSA shipped; HTTP TSA queued for v1)
- Ed25519-signed policies with canonical YAML; Ed25519-signed amendments verified by AO key on file

**End-to-end demo:** [`scripts/demo.sh`](scripts/demo.sh) walks the full flow — keygen → policy compile + sign → server boot → engagement create / authorize / activate → in-scope invoke (allow) → OOS invoke (refuse) → Markdown report → audit-chain verify. Auto-detects `jq` or `python` for JSON helpers; runs in <30 seconds.

**Performance baselines** (Ryzen 9 9950X, NVMe): per-check gate Evaluate <1 µs (allow path) / ~1 µs (refuse path); audit chain Append 865 µs/op (fsync-dominated, ~1.1k entries/sec/chain). Full per-check + per-chain numbers in [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md).

**Federal compliance posture:** [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) covers trust boundaries + adversary catalog + residual-risk register. [`docs/NIST-800-53-MAPPING.md`](docs/NIST-800-53-MAPPING.md) maps the AC / AU / SC / SI control families to auspex implementation with file:line citations.

**Onboarding:** new engineer or co-founder? Read [`ONBOARDING.md`](ONBOARDING.md) (1-day / 1-week / 1-month milestones) and [`CONTRIBUTING.md`](CONTRIBUTING.md) (PR shape, how to add wrappers / gate checks).

**License:** TBD (see [docs/12-GTM.md](docs/12-GTM.md) — likely dual: AGPL community core + commercial federal edition).

## Quick start (auspex-policyc)

```bash
go build -o bin/auspex-policyc ./cmd/auspex-policyc

# parse + validate + lint + canonical hash, in one command
./bin/auspex-policyc check internal/policy/testdata/valid/acme-external.yaml
#   validate: OK
#   lint:     OK
#   hash:     sha256:ad53391ae9fdf45aa3c5be3922f90350a5e27263003f5e4d8e361f1193f8b935

# subcommands available
./bin/auspex-policyc validate <file>     # schema validation
./bin/auspex-policyc lint     <file>     # cross-field consistency
./bin/auspex-policyc canonical <file>    # canonical YAML emit
./bin/auspex-policyc hash     <file>     # canonical SHA-256
./bin/auspex-policyc compile  <file>     # → engagement.signet.yaml (v0.2)

# operator commitment receipts (v0.3)
./bin/auspex-policyc keygen --out-priv operator.pem --out-pub operator.pub.pem
./bin/auspex-policyc sign   <signet-policy> --key operator.pem --signed-by user-jmorgan
./bin/auspex-policyc verify <signet-policy> --key operator.pub.pem
```

Full engagement-creation flow:

```bash
# 1. Compile validated engagement.yaml → signet runtime artifact
./bin/auspex-policyc compile engagement.yaml -o engagement.signet.yaml

# 2. Operator signs (Ed25519 over canonical form, signature fields excluded)
./bin/auspex-policyc sign engagement.signet.yaml --key operator.pem --signed-by user-jmorgan -o engagement.signet.yaml

# 3. Verify (any party with the public key)
./bin/auspex-policyc verify engagement.signet.yaml --key operator.pub.pem
# > signature: VALID
# > signed_by: user-jmorgan
# > signed_at: 2026-05-08T08:15:06Z
# > engagement: eng-2026-0517-acme
```

`auspex-policyc` implements the scope-as-code compiler from [docs/02-SCOPE-AS-CODE.md](docs/02-SCOPE-AS-CODE.md). v0.3 closes the engagement-creation flow (compile → sign → load). Production deployments use HSM-backed keys; dev/CI uses local PKCS8 PEM files via `keygen`.

## Engagement lifecycle (auspex-engagement)

```bash
# Generate audit chain HMAC key for this engagement
./bin/auspex-audit gen-key --out engagement.hmac.hex

# Create engagement record (state: draft)
./bin/auspex-engagement create \
    --policy engagement.signet.yaml \
    --store engagements.db \
    --audit chain.jsonl --audit-key engagement.hmac.hex

# State transitions (each writes an audit entry)
./bin/auspex-engagement authorize <id> --actor user-jdoe   # draft → authorized
./bin/auspex-engagement activate  <id> --actor user-jdoe   # authorized → active
./bin/auspex-engagement pause     <id> --actor user-jmorgan --reason "blue team detection sweep"
./bin/auspex-engagement resume    <id> --actor user-jmorgan
./bin/auspex-engagement close     <id> --actor user-jdoe --reason "engagement complete"

# Verify the audit chain offline (any party with the HMAC key)
./bin/auspex-audit verify chain.jsonl --key engagement.hmac.hex
# > rows: 5
# > hmac_chain: VALID
# > Status: VERIFIED
```

State machine: `draft → authorized → active ⇄ paused → contraction_pending → cleanup → closed → archived`. Illegal transitions refused with explicit errors. Every transition is HMAC-chained in the audit ledger; tampering with any entry breaks verification at the offending offset.

### Per-engagement audit chains (v0.2)

`auspex-control` ships two audit-chain modes:

```bash
# Production: per-engagement chain + per-engagement HMAC key
./bin/auspex-control serve \
    --audit-root /var/lib/auspex/chains \
    --audit-key-dir /etc/auspex/keys \
    --evidence-key-dir /etc/auspex/evidence-keys \
    [other flags...]

# Legacy: single shared chain (kept for migration; warned at compile time)
./bin/auspex-control serve --audit chain.jsonl --audit-key audit.hex [...]
```

The per-engagement layout means a compromise of one engagement's HMAC key cannot forge entries against any other engagement's chain. Migrate v0.1 deployments with `auspex-audit migrate-shared-to-per-engagement`. See [04-SIGNET-INTEGRATION.md](docs/04-SIGNET-INTEGRATION.md#per-engagement-chains-and-keys-v02) for the full layout and verification model.

## The wedge made executable (auspex-gate)

```bash
# Evaluate a target against a signed engagement policy
./bin/auspex-gate evaluate --policy eng.signet.yaml --pubkey op.pub.pem --target 198.51.100.42
ALLOW (check=OOSAddressCheck)
  target: 198.51.100.42
  rule: 198.51.100.0/24

./bin/auspex-gate evaluate --policy eng.signet.yaml --pubkey op.pub.pem --target 10.10.0.42
REFUSE: OOS_NETWORK_REFUSAL (check=OOSAddressCheck)
  target: 10.10.0.42
  rule: 10.0.0.0/8
  message: target "10.10.0.42" ⊂ out_of_scope_network "10.0.0.0/8"
exit: 1

./bin/auspex-gate evaluate --policy eng.signet.yaml --pubkey op.pub.pem --target 8.8.8.8
REFUSE: UNDECLARED_TARGET (check=OOSAddressCheck)
  target: 8.8.8.8
  message: target "8.8.8.8" not in any scope rule
exit: 1
```

Tampering with a signed policy breaks verification immediately:

```bash
# Modify in_scope_networks in the signed policy file
sed -i 's/198.51.100.0\/24/198.52.0.0\/24/' eng.signet.yaml
./bin/auspex-gate evaluate --policy eng.signet.yaml --pubkey op.pub.pem --target 198.51.100.42
Error: policy signature does not verify
exit: 2
```

Optional `--audit` and `--audit-key` flags log every decision to the engagement audit chain. Federal AOs can replay any decision, verify the signed policy, and confirm the chain offline.

## The agent layer (auspex-agent)

Phase 1 ships the AI red team behind the gate: **Strategist** proposes a plan, **Auspex Runner** executes each step through the gate, **Mercury** narrates the final report. Every model decision is treated as adversarial input — no agent action reaches a wrapper without `gate.Evaluate` confirming scope, classification, time, and ROE.

```bash
# End-to-end agent run against an active engagement
./bin/auspex-agent run \
    --engagement eng-2026-0517-acme \
    --goal "Discover public-facing services on customer infrastructure" \
    --policy engagement.signet.yaml \
    --operator-pubkey op.pub.pem \
    --audit-root /var/lib/auspex/chains \
    --audit-key-dir /etc/auspex/keys \
    --evidence-key-dir /etc/auspex/evidence-keys \
    --rigrun-url https://rigrun.local:8443 \
    --output report.md
```

Live event stream on stdout (`plan_proposed → step_allowed → executed → outcome` per step). Exit 0 on clean run; exit 2 when the runner escalates to operator (the engagement needs human attention before continuing). Mercury narrative is best-effort — operators always get the engagement record + audit trail + findings even if the narrative layer has trouble.

The same agent loop is exposed via the control plane at `POST /v1/engagements/{id}/run` with SSE streaming, and via the operator UI at `/ui/engagements/{id}/run`.

**Sister projects:**
- [signet](https://github.com/jeranaias/signet) — capability gate (load-bearing dependency)
- [mycelium](https://github.com/jeranaias/mycelium) — distributed local-first inference (load-bearing for IL5)
- [rigrun](https://github.com/jeranaias/rigrun) — classification-aware LLM router

---

## The wedge in one paragraph

Existing AI red team tools (XBOW, Horizon3 NodeZero, Pentera, HackerGPT, PentestGPT) compete on agent capability — "how good is the AI at finding bugs." That race converges. The unsolved problem is governance: every one of them treats the LLM as if its compliance with prompt-stated rules is load-bearing, which is the same architectural mistake that produced the Replit incident, the Cursor data exfil, and a dozen unreported customer-facing failures. **Auspex inverts the assumption.** The model is treated as adversarial input. Every tool call passes through signet checks before it fires. Scope, classification, time windows, and ROE are compiled from the SOW into executable policy the model cannot influence. Audit is HMAC-chained and federally admissible. That's a defensible product wedge, not just a feature list — and it maps cleanly onto a federal buyer who has been told for two years that "agentic security tools are coming" and has not yet seen one they can run inside an IL5 enclave.

## Why this is buildable from where we are

This isn't a greenfield bet. Critical substrate already exists:

- **signet** ships the capability gate, audit chain, classification gate, prompt-injection check, scope-drift check, and tool-call risk-tier inspector. Auspex uses signet directly; we are the **first first-class consumer of signet's full pipeline**, which simultaneously hardens signet via dogfooding.
- **mycelium** ships distributed MoE inference with mTLS/mDNS, dead-man switch, and TAK/ATAK integration. Auspex uses mycelium for engagements where data cannot leave the enclave. No competitor has this. It's a federal sales unlock.
- **rigrun** ships classification-aware LLM routing. Auspex uses rigrun to route per-engagement based on the SOW's data classification.
- **ExpertDrivenDevelopment** (the methodology doc Jesse already published for DoW personnel) frames the user model: experienced operators leveraging AI as a force multiplier, not autonomous replacement.

Auspex is the integration product these components have been waiting for.

## What this is NOT

- Not a Cobalt Strike clone. We orchestrate operator tooling; we do not ship novel implants. The EDR cat-and-mouse treadmill is a losing strategy for a non-criminal product.
- Not a "self-serve SaaS for anyone with a credit card." Distribution is closed-beta to authorized teams under SOW. See [docs/13-RISK-REGISTER.md](docs/13-RISK-REGISTER.md).
- Not a replacement for senior pentesters. Force multiplier under their direction. The product wedge dies the moment we sell otherwise.
- Not a "let the agent loose" tool. Every consequential action has a signet receipt and (for high-tier ops) human commitment.

## Plan structure

| Doc | Purpose |
|---|---|
| [00-VISION-AND-WEDGE.md](docs/00-VISION-AND-WEDGE.md) | What we're building, who buys, what's defensible |
| [01-ARCHITECTURE.md](docs/01-ARCHITECTURE.md) | System architecture, components, data flow |
| [02-SCOPE-AS-CODE.md](docs/02-SCOPE-AS-CODE.md) | The moat: SOW → executable policy compiler |
| [03-AGENT-ROLES.md](docs/03-AGENT-ROLES.md) | Multi-agent specialization and orchestration |
| [04-SIGNET-INTEGRATION.md](docs/04-SIGNET-INTEGRATION.md) | Risk tiers, checks, audit, custom plugins |
| [05-MYCELIUM-INTEGRATION.md](docs/05-MYCELIUM-INTEGRATION.md) | Local-first inference for sensitive engagements |
| [06-MODULES.md](docs/06-MODULES.md) | Recon / Vuln / Web / AD / Post-Ex / Reporting |
| [07-KNOWLEDGE-FABRIC.md](docs/07-KNOWLEDGE-FABRIC.md) | CVE / ATT&CK / OSINT / engagement memory |
| [08-TOOL-FABRIC.md](docs/08-TOOL-FABRIC.md) | Wrapping nmap / BloodHound / NetExec / Sliver as gated MCP tools |
| [09-REPORTING-AND-EVIDENCE.md](docs/09-REPORTING-AND-EVIDENCE.md) | Federal-grade deliverables, evidence chain |
| [10-COMPLIANCE.md](docs/10-COMPLIANCE.md) | NIST 800-53, FedRAMP path, IL5, CMMC L3 |
| [11-ROADMAP.md](docs/11-ROADMAP.md) | Phases 0–8, MVP through GA |
| [12-GTM.md](docs/12-GTM.md) | Federal-first GTM, design partners, pricing |
| [13-RISK-REGISTER.md](docs/13-RISK-REGISTER.md) | Dual-use, EDR treadmill, legal, distribution |
| [14-COMPETITION.md](docs/14-COMPETITION.md) | XBOW / Horizon3 / Pentera / PentestGPT / HackerGPT teardown |
| [glossary.md](docs/glossary.md) | Terminology reference — every term, every acronym, every code name |
| [operator-hardening.md](docs/operator-hardening.md) | Customer-facing deployment and operations hardening guide |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | Trust boundaries, adversaries, residual risks (v0.x) |
| [docs/NIST-800-53-MAPPING.md](docs/NIST-800-53-MAPPING.md) | AC / AU / SC / SI mapping with file:line citations |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | Hot-path baselines + how to detect regressions |
| [docs/PHASE-1-EXECUTION.md](docs/PHASE-1-EXECUTION.md) | The plan that produced the v0.x state |
| [CONTRIBUTING.md](CONTRIBUTING.md) | PR shape, how to add wrappers / gate checks |
| [ONBOARDING.md](ONBOARDING.md) | 1-day / 1-week / 1-month onboarding milestones |
| [EXPORT_CONTROLS.md](EXPORT_CONTROLS.md) | ITAR / EAR / dual-use software considerations |
| [SECURITY.md](SECURITY.md) | Vulnerability disclosure for the platform |

## Naming

`auspex` is the working code name. Roman augurs interpreted signs (recon parallel) and operated under priestly authority (signet parallel). It pairs thematically with signet without collision. Final product name is a marketing decision; the symbolic pairing of *auspex proposes / signet authorizes* should survive any rename.

Alternatives considered and parked: chimera (multi-agent), huginn (Norse recon raven), praetor (Roman magistrate), wraith, obsidian (taken), vanguard (taken), meridian (taken).

## How to read this

Read in this order if you have ~30 minutes:
1. [00-VISION-AND-WEDGE.md](docs/00-VISION-AND-WEDGE.md) — *why*
2. [01-ARCHITECTURE.md](docs/01-ARCHITECTURE.md) — *what*
3. [02-SCOPE-AS-CODE.md](docs/02-SCOPE-AS-CODE.md) — *the moat*
4. [11-ROADMAP.md](docs/11-ROADMAP.md) — *when*
5. [12-GTM.md](docs/12-GTM.md) — *who pays*

Read everything if you're considering co-founding or investing.

## Open decisions

Tracked in [docs/OPEN-DECISIONS.md](docs/OPEN-DECISIONS.md). The big ones:

- **Co-founder.** A senior offensive operator with federal Rolodex is the highest-leverage hire. Without this, the product decisions will be subtly wrong. Finding this person is the gating activity for committing real engineering hours.
- **Entity.** Thornveil product or separate entity. Federal positioning argues Thornveil; speed argues separate.
- **License.** Dual-license vs proprietary. Recommendation: AGPL community core, commercial federal edition. See [12-GTM.md](docs/12-GTM.md).
- **C2 posture.** Wrap Sliver/Havoc/Mythic vs ship our own. Strongly lean wrap.
