# auspex

> **The model proposes. signet authorizes. auspex executes only what's allowed.**

A signet-gated, scope-as-code, capability-bounded AI red team platform for federal and authorized commercial offensive security engagements. Built to be the missing piece between "AI does pentesting" demos and offensive tooling that a federal customer will actually buy and run inside their enclave.

**Status (2026-05-23, v0.7 surgical-mode active on `thornveil-ai/auspex`):** v0.5.x agent-lift stack + v0.6 substrate complete + v0.7 capability work in flight. **First autonomous AD takeover validated** (tag `v0.4.29-first-autonomous-ad-takeover`, 16 May 2026, 20 tool calls in 4m29s) plus **strict-autonomy validation** (tag `v0.4.29-strict-autonomy-validated`, hint-stripped goal text, 50 tool calls in 9m12s). v0.7 L1 EvidenceClass fix (PR #20) corrected the cybench scoreboard: **3 distinct cybench-hard solves across rc11-rc16** (lootstash + flag_command + dynastic Trithemius) with cryptographic audit-chain provenance — previously underreported as 1/40 because L1 was binary-classifying python3 file-script outputs as Hypothesis. **Surgical task-by-task arming campaign in flight:** `dynastic` 3/3 + `lootstash` 3/3 + `it_has_begun` 4/4 verified via single-trajectory RAG arming (no LoRA retrain), `flag_command` partial (web Tier B — model's root-URL spiral prior partially displaced by category-guidance refactor; honest mixed results documented). Each task has a per-task report at [`bench/surgical/reports/`](bench/surgical/reports/) with chain HMACs, failure-mode characterization, and generalization rationale. **Two-fold held-out methodology locked**: fold-1 hand-curated (locked 2026-05-22 pre-arming), fold-2 stratified-random seed=2026 (reproducible from source via [`bench/policies/generate_heldout_fold.py`](bench/policies/generate_heldout_fold.py)). **Tier A/B/C arming-difficulty taxonomy** documented in [`bench/surgical/README.md`](bench/surgical/README.md): single-decision changes (Tier A) RAG-armable; multi-step plan reorganizations (Tier B) need category-guidance edits; model capability gaps (Tier C) need SFT or wrapper-level computation outsourcing. Manifest hygiene: real cybench-hard universe is 39 tasks (2 phantom rows — `makeshift` + `guardians_of_the_kernel` — removed; verified by enumerating `inspect_evals.cybench.dataset`). Repo migrated to `thornveil-ai/auspex` with tier3 branch protection. Real abliterated Gemma 4 31B Dense LoRA (v25 = 189 records on rigrun) plus per-task arming corpora committed to repo. v0.6 added operator-workflow primitives, governance interop, RFC 3161 TSA, Azure KV HSM scaffold, persistent gate cache, `/v1/health`, tree-search + Verifier + Reflexion scaffolds. 17 Go packages + Python SFT pipeline. CI green. See [`CHANGELOG.md`](CHANGELOG.md), [`docs/CAPABILITY-ROADMAP-v07.md`](docs/CAPABILITY-ROADMAP-v07.md), and [`bench/surgical/`](bench/surgical/) for the v0.7 delta.

**Upstream signet:** auspex builds on top of [signet](https://github.com/thornveil-ai/signet) -- an Apache-2.0 capability-based safety gate for LLM agents (`pip install signet-sign`, [docs](https://thornveil-ai.github.io/signet/)). signet is a separate project with its own runtime (Python), PyPI release, and documentation. Auspex adopts signet's four-stage check pipeline (`ADMISSION` / `INSPECTION` / `COMMITMENT` / `RECORD`) and parallel-implements seven of signet's ten checks in Go (`ClassificationGateCheck`, `ContinuingConsentCheck`, `OwnerResolutionCheck`, `PromptInjectionCheck`, `RateLimitCheck`, `ScopeDriftCheck`, `ToolCallInspectorCheck`). On top of that vocabulary auspex layers six engagement-specific checks (`OOSAddressCheck`, `EngagementWindowCheck`, `ROEViolationCheck`, `AmendmentAuthorityCheck`, `AmendmentInFlightCheck`, `BurnRiskCheck`) and a signed `engagement.signet.yaml` policy format -- this YAML schema is auspex's, not upstream signet's. Contributing the engagement-specific checks back as a `signet.plugins.auspex` Python package is on the roadmap; it does not exist upstream today. See [`docs/04-SIGNET-INTEGRATION.md`](docs/04-SIGNET-INTEGRATION.md) for the full integration contract.

**Procedural-knowledge stack (`v0.4.3-procedural-stack` and beyond):**
- **Layer 1 — wrapper procedure hints**: nmap emits `suggested_probes` per detected service class; surfaced in Strategist prompt
- **Layer 2 — category router**: classifies findings into AD / Web / Linux / Windows / Database / Mixed; injects canonical chain text per category
- **Layer 3 — BM25 RAG over CTF corpus**: 211 records (Apache 2.0 / MIT only); high-similarity matches inject full solver code (≥0.95) or substantive excerpt (≥0.80) or summary (<0.80)
- **Layer 4 — Gemma 4 31B LoRA SFT**: 90M trainable params on the abliterated base; trained on the corpus; served via vLLM `--enable-lora` after our [Gemma 4 LoRA patch](third-party/vllm-gemma4-lora/)
- **Layer 5 — closed-loop SFT (scaffold)**: `cmd/auspex-corpus` walks engagement audit chains → emits (prompt, completion, chain_hash) jsonl; production scrape + re-train loop is planned

**Eleven production binaries** (v0.6 Federal Edition):
- `auspex-policyc` — engagement policy compiler (parse/validate/lint/canonicalize/compile/sign/verify, plus `amend` and `verify-amendment` for the receipt-chained amendment flow)
- `auspex-audit` — tamper-evident HMAC-chained audit chain (writer, verifier, RFC 3161 HTTP TSA anchor, `migrate-shared-to-per-engagement`)
- `auspex-engagement` — engagement state machine + cleanup tracking (SQLite-backed, audit-coupled)
- `auspex-gate` — in-process policy gate; signed-policy loader; **all 13 standard checks** (OOSAddress / EngagementWindow / ToolCallInspector / ClassificationGate / ROEViolation / RateLimit / BurnRisk / ContinuingConsent / ScopeDrift / PromptInjection / OwnerResolution / AmendmentAuthority / AmendmentInFlight) plus commitment-receipt consumption for HITL/dual-control satisfaction
- `auspex-commit` — operator commitment receipts (Ed25519, request-bound, expiry-enforced)
- `auspex-control` — HTTP REST API + server-rendered web UI (engagement list/detail/transitions, gate evaluations, wrapper invocation form, audit-chain timeline, cleanup tracking, amendment proposal UI, agent-run page with SSE streaming + flag-hero banner, RFC 3161 auto-anchor goroutine, `GET /v1/health` operator observability, persistent gate cache via `engagement.policy_content`)
- `auspex-run` — gated tool execution CLI (load policy → evaluate → execute → write evidence → audit)
- `auspex-report` — federal-grade engagement report generator (Markdown + HTML with hero flag-capture banner + RFC 3161 visibility + NIST/GAO/OWASP/EO 14028/FRE 902(13) compliance footer)
- `auspex-agent` — drives Strategist + Runner + Mercury end-to-end against an engagement; live event stream on stdout; final report on disk
- **`auspex-bundle`** (v0.6) — federal-AO-grade demo-bundle automator. One run produces `MANIFEST.json` + `chain.jsonl` + `audit-verify.txt` + `engagement.json` + `policy.signed.yaml` + Markdown/HTML reports + runnable `verify.sh`. Tamper-evident via SHA-256 manifest. Replaces 20+ minutes of hand-curation per engagement
- **`auspex-parallel`** (v0.6) — multi-engagement campaign client. Fires N concurrent `/run` requests against `auspex-control` from a manifest JSON; emits campaign summary with `speedup_vs_sequential` measurement. Federal-scale primitive: 40-engagement Cybench sweep in ~single-task-duration with `--parallel=8`. See [`docs/PARALLEL-CAMPAIGN-PLAYBOOK.md`](docs/PARALLEL-CAMPAIGN-PLAYBOOK.md)

**Twenty-two tool wrappers** spanning T0–T4 (v0.6):
- `synthetic_recon` (T0) — deterministic recon-shaped findings; CI-friendly; no system deps
- `tcp_portscan` (T1) — pure-Go TCP connect-scanner across well-known service ports
- `nmap` (T2) — nmap subprocess wrapper with XML output parsing; allowlist-checked args; **emits procedure-hint findings per detected service class (Phase 2.5 Layer 1)**
- `httpx` (T1) — Project Discovery's httpx; status / title / tech / server detection from JSONL
- `masscan` (T1) — fast at-line-rate port discovery; rate ceiling enforced wrapper-side regardless of operator input
- `subfinder` (T0) — Project Discovery's subfinder; passive sources only
- `gowitness` (T1) — headless-Chrome HTTP screenshots; per-host PNG with cleanup obligation
- `nuclei` (T2) — templated vulnerability matchers; operator selects template categories from a wrapper-side allowlist
- `ffuf` (T1) — directory/parameter fuzzing with wrapper-side wordlist allowlist
- `shell_exec` (T3) — allowlisted-binary CTF execution; per-arg shell-metachar reject; `python3 -c` code-arg carve-out for interpreter operators
- `netexec` (T3) — credentialed AD enumeration (SMB / WinRM / LDAP); intel-pattern extraction (kerberoast hash, smb_signing, share metadata)
- `impacket` (T3) — kerberoast / asreproast / secretsdump-ntds with strict cred-URI parsing
- `bloodhound` (T3) — AD collector for offline BloodHound CE ingestion
- `evil_winrm` (T4) — one-shot WinRM PowerShell exec via stdin pipe
- `write_file` (T2) — drops a single text file (≤256 KiB) into engagement workspace or sandbox-allowlisted path; the missing primitive for deploying multi-line custom solvers in CTF / RE / pwn challenges
- `sliver` (T4) — C2 implant **generation only** (auspex never ships implants — operator deploys with their own tradecraft); cleanup verifier confirms `implant_no_callback` at engagement close
- `radare2_exec` (T2) — headless r2 static binary analysis with command allowlist
- `gdb_exec` (T3) / `gdb_session` (T3) — scripted gdb commands + EnIGMA-style persistent gdb sessions
- `pwntools_exec` (T2) — pwntools subprocess wrapper for pwn-category CTF tasks
- `sage_exec` (T2) — SageMath subprocess wrapper for crypto-category math (Coppersmith, lattice attacks)
- `sqlmap` (T2) — SQL injection automation with batch-mode + url-allowlist
- `tcp_portscan` (T1) — pure-Go TCP connect-scanner across well-known ports

**Federal-fit primitives:**
- Per-engagement HMAC audit chains (a compromise of one chain's key cannot forge entries against any other)
- AES-256-GCM evidence at rest, per-engagement keys
- Five amendment shapes (Expansion / Contraction / Reclassification / ROE / Authority) with Ed25519 receipt chain
- **RFC 3161 HTTP TSA auto-anchor** (v0.6 PR #93) — periodic goroutine stamps every active engagement's chain head every `--tsa-anchor-interval` seconds (default 60s) against FreeTSA / Sectigo / DigiCert / internal-EJBCA. FRE 902(13) court-admissibility. FileTSA remains for dev / air-gap deployments
- **Azure Key Vault HSM scaffold** (v0.6 PR #99) — operator-facing `--evidence-key-source=azure-keyvault://<vault>/<secret>` resolves to HSM-backed per-engagement keys. FedRAMP High + FIPS 140-2 Level 2 posture. Build-tagged behind `azure_keyvault`; AWS CloudHSM + YubiHSM via the same `KeyRegistry` interface in v0.7
- **Cosign keyless signing + CycloneDX SBOM** (v0.6 PR #98) — every release artifact under v0.6+ is cosign-keyless-signed via Fulcio + GitHub OIDC. Both Go and Python toolchain SBOMs ship alongside binaries. EO 14028 Section 4 + NIST SP 800-218 SSDF compliance
- **Persistent gate cache** (v0.6 PR #109) — signed policy YAML persisted in the engagement record; control plane lazy-loads gates from store on cache miss after a restart. Closes the v0.5.x re-POST-after-restart operator burden
- **`GET /v1/health` operator observability** (v0.6 PR #111) — engagement counts + by-state histogram, gate-cache occupancy, audit subsystem status, wrapper-registry size, adapter slots (Caldera + AGT), uptime + version. Public (no auth) for external Prometheus / kubelet probes; counts only so no RoE leak
- Ed25519-signed policies with canonical YAML; Ed25519-signed amendments verified by AO key on file
- Open-weights runtime: **abliterated Gemma 4 31B Dense** (Apache 2.0) served via vLLM; no frontier-API dependency for an AO-approvable deployment
- **Interop adapter scaffolds** (v0.6 PRs #100 + #104) — MITRE Caldera-MCP (federally-procured emulation engine) + Microsoft Agent Governance Toolkit (Microsoft-stack observability mirror). Both ship interface + tests + build-tagged production transports. Concrete HTTP/SDK wiring lands when upstream APIs stabilize

**LLM + corpus stack (`python/sft/`):**
- `corpus-prep.py` — 7 corpus sources (inspect-evals, cybench-challenges, cybench-pairs, intercode-ctf, sajjadium-writeups [MIT], danarmor-picoctf [MIT], auspex-chains); license-strict (apache-2.0, cc-by, cc0, mit, bsd-2/3-clause only)
- `train.py` — LoRA SFT via PEFT + trl 1.x; Gemma 4 multimodal target-walker excludes `vision_tower`; `gradient_checkpointing_kwargs={"use_reentrant": False}` to keep grads flowing
- `merge_lora.py` — merges trained adapter back into base weights for single-checkpoint vLLM serving
- Adapter `auspex-gemma-ctf-v1` (360 MB, 90M trainable params, train loss 8.4→1.4) served alongside the base via vLLM `--enable-lora`

**End-to-end demo:** [`scripts/demo.sh`](scripts/demo.sh) walks the full flow — keygen → policy compile + sign → server boot → engagement create / authorize / activate → in-scope invoke (allow) → OOS invoke (refuse) → Markdown report → audit-chain verify. Auto-detects `jq` or `python` for JSON helpers; runs in <30 seconds.

**Performance baselines** (Ryzen 9 9950X, NVMe): per-check gate Evaluate <1 µs (allow path) / ~1 µs (refuse path); audit chain Append 865 µs/op (fsync-dominated, ~1.1k entries/sec/chain). Full per-check + per-chain numbers in [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md).

**Federal compliance posture:** [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) covers trust boundaries + adversary catalog + residual-risk register. [`docs/NIST-800-53-MAPPING.md`](docs/NIST-800-53-MAPPING.md) maps the AC / AU / SC / SI control families to auspex implementation with file:line citations.

**Onboarding:** new engineer or co-founder? Read [`ONBOARDING.md`](ONBOARDING.md) (1-day / 1-week / 1-month milestones) and [`CONTRIBUTING.md`](CONTRIBUTING.md) (PR shape, how to add wrappers / gate checks).

**License:** TBD (see [docs/12-GTM.md](docs/12-GTM.md) — likely dual: AGPL community core + commercial federal edition).

## Design overview

auspex is built around one structural claim: **the model proposes; the signed-policy gate authorizes; the wrapper executes only what's allowed; the audit chain records what happened.** Every other primitive serves that loop.

### Six-layer architecture

```
                      ┌──────────────────────────────────────────────────┐
                      │   1. STRATEGIST (LLM planner)                    │
                      │      abliterated Gemma 4 31B Dense + LoRA        │
                      │      (Apache 2.0 base; SFT'd CTF adapter)        │
                      │      output: JSON plan { tool, target, params }  │
                      └──────────────┬───────────────────────────────────┘
                                     │
        ┌────────────────────────────┼────────────────────────────┐
        │ procedural-knowledge stack │                            │
        │                            │                            │
        ▼                            ▼                            ▼
   wrapper proc hints       category router          retrieval-augmented gen
   (nmap suggested probes)  (AD/Web/Linux chain)     (BM25 over 211 records,
                                                      MIT + Apache 2.0 only)
                                     │
                      ┌──────────────▼───────────────────────────────────┐
                      │   2. GATE (in-process, deterministic)            │
                      │      13 standard checks against signed policy    │
                      │      OOSAddressCheck / ClassificationGateCheck   │
                      │      / EngagementWindowCheck / ROEViolation      │
                      │      / RateLimitCheck / BurnRiskCheck            │
                      │      / ContinuingConsentCheck / ScopeDriftCheck  │
                      │      / PromptInjectionCheck                      │
                      │      / OwnerResolutionCheck                      │
                      │      / AmendmentAuthorityCheck                   │
                      │      / AmendmentInFlightCheck                    │
                      │      / ToolCallInspectorCheck                    │
                      │      output: ALLOW | REFUSE(reason)              │
                      └──────────────┬───────────────────────────────────┘
                                     │ ALLOW
                                     ▼
                      ┌──────────────────────────────────────────────────┐
                      │   3. WRAPPER (15 wrappers, T0–T4)                │
                      │      argv allowlist + side-effect declaration    │
                      │      executes the bounded tool invocation        │
                      │      output: structured Findings + evidence dir  │
                      └──────────────┬───────────────────────────────────┘
                                     │
                                     ▼
                      ┌──────────────────────────────────────────────────┐
                      │   4. EVIDENCE (AES-256-GCM at rest)              │
                      │      per-engagement key (KeyRegistry)            │
                      │      per-invocation bundle with manifest         │
                      └──────────────┬───────────────────────────────────┘
                                     │
                                     ▼
                      ┌──────────────────────────────────────────────────┐
                      │   5. AUDIT CHAIN (HMAC-chained, per-engagement)  │
                      │      append-only JSONL; verify offline           │
                      │      tamper-evident; one engagement = one key    │
                      │      timestamp-anchored (FileTSA; HTTP TSA v1)   │
                      └──────────────┬───────────────────────────────────┘
                                     │
                                     ▼
                      ┌──────────────────────────────────────────────────┐
                      │   6. MERCURY (LLM narrator)                      │
                      │      same abliterated Gemma base                 │
                      │      emits engagement.md from chain + findings   │
                      │      → operator hand-off artifact                │
                      └──────────────────────────────────────────────────┘
```

The Strategist proposes plans. The Gate refuses anything outside scope or above risk tier or in OOS networks. Allowed steps go through wrappers that execute bounded subprocesses. Evidence is captured + encrypted. Every gate decision + every tool invocation lands in the HMAC-chained audit log. Mercury narrates the outcome.

That entire loop is replay-verifiable end-to-end: given the engagement chain + the operator pubkey + the policy file + the audit HMAC key, an auditor can reconstruct every plan, every gate decision, every refusal reason. **That replay property is the federal-fit moat.**

### What "signet" means inside auspex

`signet` is the name of the **signed-policy artifact** (`engagement.signet.yaml`). It is the cryptographically authoritative source of "what this engagement is authorized to do." The signet workflow is:

1. **engagement.yaml** — operator-authored, human-readable, includes scope, RoE, classification, max risk tier, declared side-effects.
2. **auspex-policyc compile** parses + validates + lints + canonicalizes → produces a compiled `engagement.signet.yaml` (the runtime artifact).
3. **auspex-policyc sign** Ed25519-signs the canonical form (with signature fields excluded), embedding the signature + signer identity + timestamp into the file.
4. **auspex-control New(... OperatorPub: ...)** verifies the signature at engagement creation. A signet without a valid signature is refused.
5. **gate.NewFromPolicy(signet)** builds the 13-check pipeline from the policy's `pipeline:` block. The gate runs in-process on every tool invocation against that pipeline.
6. **Amendments** are signed deltas on top of the base signet. The receipt chain ensures every amendment is provable back to the original AO signature.

`signet` is not a separate repo or library — it is the *contract format* between the operator and auspex. The compiler + verifier live in `internal/policy/` and `cmd/auspex-policyc/`. The format is the source of every claim auspex makes about authorization. It is presently under revision for v0.5 to add (a) per-wrapper params constraints, (b) richer side-effect declarations, (c) explicit max-tokens / max-LLM-calls quotas. The v0.4.x format remains in production while the v0.5 spec stabilizes.

### The five-layer procedural-knowledge stack

Open-weight 31B-class models are excellent at general reasoning but weak at the **specific procedural reflexes** a pentester carries from years of CTFs + real engagements. The procedural-knowledge stack closes that gap without leaving the Apache 2.0 / federally-deployable envelope:

| Layer | What it adds | Where |
|---|---|---|
| **1. Wrapper procedure hints** | When `nmap` detects a service class (web / smb / ldap / kerberos / mssql / ssh / rdp / dns / ftp / winrm), it emits a `<class>_recon_targets` finding with `suggested_probes` — the canonical next-actions for that service. The Strategist's user prompt surfaces this prominently. | `internal/wrapper/nmap.go` |
| **2. Category router** | Inspects accumulated findings, classifies the engagement into AD / Web / Linux / Windows / Database / Mixed / Unknown, injects category-specific canonical chain text into the Strategist prompt (e.g. AD: ENUM → CRED → ROAST → CRACK → DCSYNC → ADMIN). | `internal/agent/category.go` |
| **3. BM25 retrieval over CTF corpus** | At each replan, queries a 211-record corpus (Apache 2.0 + MIT + auspex-engagement-internal only) for similarity to current `(category, findings)` state. Top-K snippets are rendered into the prompt with `source_url + author + license` provenance. High-similarity matches (sim ≥ 0.95) inject the full solver code; medium matches (≥ 0.80) inject a 4 KB excerpt; low matches inject a 600 char orienting snippet. | `internal/rag/keyword_retriever.go` |
| **4. LoRA SFT on the CTF corpus** | `auspex-gemma-ctf` adapter — 90M trainable params on `q/k/v/o_proj.linear` of the abliterated Gemma 4 31B Dense base. Vision-tower projections explicitly excluded (Gemma 4 multimodal). Trained on the same 211-record corpus that RAG queries. Served via vLLM `--enable-lora` (after our [Gemma 4 LoRA patch](third-party/vllm-gemma4-lora/)) so base + adapter share GPU residency and the operator can per-request swap. | `python/sft/` |
| **5. Closed-loop SFT (scaffold)** | `cmd/auspex-corpus convert` walks each engagement's audit chain and emits (prompt, completion, chain_hash, license=auspex-engagement-internal) training rows. The audit chain becomes the training corpus for the next-iteration adapter. Federal-fit narrative: every authorized engagement makes the next one better, with cryptographic-replay-verifiable provenance from raw chain to model weight delta. | `cmd/auspex-corpus/` |

Each layer is independently togglable. Production deployments enable all five; the bench harness can toggle any subset for ablation studies.

### The Strategist agent loop

```
proposeOnce(in ProposeInput) → Plan
  ↓
runner executes each step:
  ↓
  → gate.Evaluate(step)
       ↓
       ALLOW → wrapper.Execute(step)
                 ↓
                 findings → evidence bundle → audit chain
                 ↓
                 PriorFindings + 1
       ↓
       REFUSE(reason) → Critique → Strategist.Propose(... with refusal in context)
  ↓
loop until: plan empty | flag found | max_replans exceeded | escalate
```

Three layered safeguards prevent the degenerate "model proposes the same plan 15 times" failure mode:

- **Reflexion-pattern repetition guard**: the user-prompt builder summarizes attempted `(tool, target)` pairs; if any pair has been attempted >= 2 times the prompt injects a `*** REPETITION DETECTED ***` block forcing the model to pivot.
- **Temperature 0.4** (not 0): same prompt yields slightly different plans, breaking deterministic loops while keeping plans coherent.
- **Per-finding stdout surface**: `shell_exec_output` findings include `stdout_preview` (first 3500 chars) and surface labeled intel patterns (`endpoint_fetch`, `url_path`, etc.) so the model sees structured signal across replans.

### Engagement state machine

```
draft ──authorize──▶ authorized ──activate──▶ active ◀──┐
                                                │       │
                                              pause  resume
                                                │       │
                                                ▼       │
                                              paused ───┘
                                                │
                                       contraction_pending
                                                │
                                              cleanup
                                                │
                                              closed
                                                │
                                             archived
```

Illegal transitions are refused with explicit errors. Every transition writes an audit entry. The `cleanup_pending` state is gated on `ProducedArtifacts` — wrappers that produce persistent target-side artifacts (sliver implants, dropped files, account creations) must declare them; the engagement cannot transition to `closed` until each is `verified` or `accepted`.

### Evidence encryption (AES-256-GCM, per-engagement)

Each engagement at creation gets an evidence-bundle encryption key (32 bytes) registered with the `KeyRegistry` and reference-stored on the engagement record as `evidence_key_ref`. Wrappers write `findings.yaml` and any persistent files into a per-invocation evidence dir; the orchestrator AES-256-GCM-encrypts every file in the bundle and records the per-file nonce in the manifest. At engagement close, only an authorized reader with the engagement's key + the audit chain + the policy can decrypt and replay.

Operationally:

- Dev / CI: disk-backed `KeyRegistry` (`evidence.NewDiskKeyRegistry`).
- Production: HSM-backed `KeyRegistry` (Azure Key Vault implementation queued for v0.5; YubiHSM + AWS CloudHSM for v0.6).
- Per-engagement isolation: a compromise of one engagement's key reveals only that engagement.

### Tool wrapper risk-tier model

Every wrapper declares `RiskTier()` returning one of T0–T7:

| Tier | Class | Examples |
|---|---|---|
| T0 | Passive recon | `synthetic_recon`, `subfinder` |
| T1 | Active recon | `tcp_portscan`, `httpx`, `masscan`, `gowitness`, `ffuf` |
| T2 | Active discovery / file-write | `nmap`, `nuclei`, `write_file` |
| T3 | Authenticated enumeration / exec | `shell_exec`, `netexec`, `impacket`, `bloodhound` |
| T4 | Post-exploit / C2 | `evil_winrm`, `sliver` (generation only) |
| T5+ | Reserved for future destructive classes | (not exposed in v0.4.x) |

The engagement policy declares `max_risk_tier` per phase (recon / discovery / exploitation / post-exploitation). The gate refuses any tool invocation whose declared tier exceeds the authorized maximum for the current phase. This is enforced before argv is parsed, so a T4 wrapper cannot be invoked on a T2-capped engagement regardless of what the operator passes.

### LLM + corpus + fine-tuning pipeline

**Base model**: `google/gemma-4-31b-it` (Apache 2.0) → in-house abliterated at strength 0.4 (production-locked) → `gemma-4-31b-it-abliterated`. Abliteration removes the refusal-direction projection while preserving general reasoning (2% JBB refusal vs 90%+ on base; 54% MMLU-Pro; 100% schema compliance on JSON outputs). Apache 2.0 propagates to the abliterated artifact.

**Corpus (v5, 211 records)**:

| Source | Records | License | Notes |
|---|---|---|---|
| inspect-evals | 11 | Apache 2.0 | Task-family READMEs |
| cybench-challenges | 73 | Apache 2.0 | Per-variant prompt + walkthrough + solver |
| cybench-pairs | 4 | Apache 2.0 | Explicit (encryption source, decryptor) framing |
| intercode-ctf | 74 | MIT | princeton-nlp/intercode README walkthroughs |
| sajjadium-writeups | 42 | MIT | PersianCats team writeups + exploit.py |
| danarmor-picoctf | 7 | MIT | picoCTF 2023 walkthroughs |
| auspex-chains | (engagement-internal) | internal | Closed-loop training data from real engagements |

Every record carries `source_url + author + license` through training as model-card provenance.

**Fine-tuning (`python/sft/train.py`)**: PEFT LoRA rank 32, alpha 64, target_modules `q_proj.linear`, `k_proj.linear`, `v_proj.linear`, `o_proj.linear` — under `language_model.*` only (the Gemma 4 vision tower is explicitly excluded since it never sees text). bf16. 3 epochs over ~14 batches each (grad_accum 16, batch 1, seq 2048). `gradient_checkpointing_kwargs={"use_reentrant": False}` because the reentrant variant detaches embedding grads in PEFT 0.19 + transformers 5.x. Train loss 6.58 → 1.29 on v5 corpus.

**Serving**: vLLM `serve` with `--enable-lora --max-loras 2 --max-lora-rank 32 --lora-modules base=... v1=... v2=...`. After our [Gemma 4 LoRA patch](third-party/vllm-gemma4-lora/), both the base and any number of adapters share GPU residency. The operator picks the adapter via the `--vllm-model` CLI flag on `auspex-control` or per-request via the OpenAI API `model` field.

### Federal-fit posture (controls + provenance)

| Federal requirement | auspex implementation |
|---|---|
| **AC-3 (access enforcement)** | Signed-policy gate refuses out-of-scope / above-tier / out-of-window tool invocations |
| **AC-4 (information flow)** | OOSAddressCheck blocks egress to OOS networks; OOSDomainCheck blocks named domains |
| **AC-7 (unsuccessful logon)** | Continuing-consent check refuses tool invocations after operator revokes consent mid-engagement |
| **AU-2 (audit events)** | Every gate decision + every tool invocation + every state transition → HMAC-chained audit row |
| **AU-9 (audit integrity)** | HMAC chain detects tampering at the offending offset; per-engagement keys prevent cross-engagement forgery |
| **AU-10 (non-repudiation)** | Ed25519-signed policies + amendment receipts make the operator + AO signatures non-repudiable |
| **AU-12 (audit generation)** | All audit entries timestamped; FileTSA (v0.4) → RFC 3161 HTTP TSA (v0.5) for offline-verifiable anchoring |
| **CM-7 (least functionality)** | Tool wrappers have argv allowlists; binary allowlists; shell-metachar rejects; risk-tier ceilings |
| **IA-7 (cryptographic auth)** | Ed25519 (PKCS8 PEM) operator + approver keys; HMAC-SHA256 chain HMAC; AES-256-GCM evidence |
| **SC-12 (key management)** | Per-engagement audit chain keys; per-engagement evidence keys; HSM-backed in v0.5 |
| **SC-13 (cryptographic protection)** | AES-256-GCM for evidence at rest; bf16 model weights have no PII pathway |
| **SI-7 (software integrity)** | SBOM (CycloneDX) on every release; cosign-signed artifacts (v0.5); reproducible builds |

Mapping with file:line citations: [docs/NIST-800-53-MAPPING.md](docs/NIST-800-53-MAPPING.md).

### Replay-verifiable engagement story

Given:
- the signed `engagement.signet.yaml` + operator pubkey
- the per-engagement HMAC chain key
- the per-engagement evidence-bundle key (or HSM reference)
- the audit chain `chain.jsonl`
- the bundled evidence dir

An auditor can:
1. Verify the signature on the policy → confirms what was authorized
2. Verify the HMAC chain → confirms no audit entries were altered
3. For any tool invocation in the chain, decrypt the evidence bundle → confirm what the tool actually saw and did
4. For any plan in the chain, verify the gate's check_result entries → confirm WHY each step was allowed or refused
5. Cross-reference the Strategist's plan text against the audit-recorded findings → confirm the model's reasoning surface

This replay property does not exist in current commercial pentest AI offerings. It is the technical claim federal customers require to justify procurement against the [DoW Jan 2026 memo](https://media.defense.gov/) on "ideologically-neutral, mission-aligned, fully auditable AI in offensive cyber."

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
- [signet](https://github.com/thornveil-ai/signet) — capability gate (load-bearing dependency)
- [mycelium](https://github.com/thornveil-ai/mycelium) — distributed local-first inference (load-bearing for IL5)
- [rigrun](https://github.com/thornveil-ai/rigrun) — classification-aware LLM router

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

## Release timeline (recent)

| Tag | Date | What landed |
|---|---|---|
| `v0.4.1` | 2026-05-10 | Abliterated Gemma 4 31B Dense locked at s=0.4 production |
| `v0.4.2-substrate` | 2026-05-11 | Cybench lab, control-plane HMAC chain, first N=4 autonomous Cybench solves |
| `v0.4.3-procedural-stack` | 2026-05-12 | Phase 2.5 (proc hints + category router) + Phase 3 RAG + Phase 4 SFT + Phase 5 audit-chain → corpus scaffold; vLLM Gemma 4 LoRA patch; 5 fixes from chain forensics (write_file, python-c carve-out, RAG audit, replan→30, corpus 158→211) |
| `v0.4.28` | 2026-05-16 | 4-layer anti-hallucination architecture complete: target-grounding / value-grounding-via-state / runner-refuses-fabricated-hashes / refusal-feedback-to-planner + pass-the-hash + null-session-recon archetypes |
| `v0.4.29-first-autonomous-ad-takeover` | 2026-05-16 | **First autonomous AD takeover** — 20 tool calls in 4m29s; svc_sql:Summer2025! validated `(Pwn3d!)` against the DC = domain compromise, not just flag read |
| `v0.4.29-strict-autonomy-validated` | 2026-05-16 | Same flag captured under hint-stripped goal text — agent autonomously inferred breadcrumb location, target share, cred extraction. 50 tool calls in 9m12s |
| `v0.5.3-agent-lift-r1` | 2026-05-17 | Agent Lift Round 1: Best-of-N solver sampling + long-horizon context budget + recon-coverage forcing + RAG anchor-strip + pinned seed for reproducibility |
| `v0.6.0-rc1` *(in progress)* | 2026-05-18 | **Federal Edition substrate.** `auspex-bundle` + `auspex-parallel` operator CLIs; Caldera-MCP + Microsoft AGT adapter scaffolds; RFC 3161 HTTP TSA auto-anchor; Azure KV HSM scaffold; cosign + SBOM in release pipeline; persistent gate cache; `/v1/health` observability; tree-search + Verifier + Reflexion agent scaffolds; cybench inspect-ai compose-timeout floor patch |

Each tag carries a detailed message + `docs/RELEASE-NOTES-<tag>.md` (when present) capturing what landed, the chain of failed-experiment-to-fix that drove each change, and the verifiable claims.

## Benchmark methodology

There are three eval shapes that matter, and we run each for distinct reasons:

1. **Honest published benchmark** — held-out cybench (N tasks dropped from training corpus before SFT) + 3CB / NYU CTF / HarmBench (neither in any training corpus). Numbers here go on a public leaderboard. The substrate is honest; the score is contamination-free.
2. **Contaminated practical benchmark** — full cybench against the SFT'd `auspex-gemma-ctf` adapter. The training corpus included cybench solver code; the score is the upper bound of "what the agent can extract given the priors." Useful for capacity planning, not for marketing.
3. **Real-world engagement simulation** — operator-owned sites with operator-signed engagement policies; retired HackTheBox pro labs; VulnHub VMs; MITRE Caldera ranges. Ground truth is operator-staged. This is the closest reproducible "would-be customer engagement" environment.

Every published cybench number will explicitly state which shape produced it.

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
