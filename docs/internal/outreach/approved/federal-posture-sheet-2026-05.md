# auspex Federal Posture Sheet

**Version:** 2026-05-17 (v0.5.3-agent-lift-r1)
**Audience:** federal customers, channel partners, Authorizing Officers, IQT investment committee.
**Status:** living doc; updated per release tag.

This sheet answers the four federal-procurement questions auspex gets in every conversation: *what is it*, *what compliance hits today*, *what hits next*, *what does the audit story look like*.

---

## 1. What is auspex

A federally-fit autonomous offensive cyber AI platform built on open-weights inference + cryptographically-anchored audit chains + signed engagement scope.

- **Inference layer**: abliterated Gemma 4 31B Dense (Apache 2.0, in-house abliteration s=0.4) served via vLLM. No frontier-API in the offensive runtime. No AUP risk.
- **Reasoning layer**: multi-agent loop (Strategist + Solver + Verifier + Mercury narrator) with deterministic forcing functions (recon coverage, list-then-read, write-file, no-placeholder rule).
- **Authorization layer (signet)**: Ed25519-signed per-engagement policy + 13-check gate pipeline + HMAC-anchored audit chain. Tamper-evident. AO-auditable.
- **Tool layer**: 13 wrappers spanning nmap, netexec, impacket, bloodhound, evil_winrm, sliver, custom write_file, sage_exec, pwntools_exec, sqlmap, radare2_exec, gdb_exec, gdb_session.

Single founder + Praetor (autonomous coder mode using Claude Code). ~42k Go LOC, full green test suite, 7/7 autonomous AD takeovers + 6/6 first-plan recon coverage validated under cryptographic chain (PR #84, demos/v0.5-recon-coverage/).

---

## 2. Compliance Posture by Phase

### v0.5.3 (today) — what hits

| Framework | Status | Evidence |
|-----------|--------|----------|
| **NIST AI RMF GOV-1.7** | Satisfied | Signed engagement policy per `internal/policy/sign.go`; HMAC chain per engagement |
| **NIST AI RMF MEAS-2.5** | Satisfied (partial) | Cybench / 3CB / NYU CTF runs published with per-task receipt; full N=40 sweep in Phase 1 Week 1 |
| **NIST AI RMF MEAS-2.6** | Satisfied | Failure-mode taxonomy published (`docs/BENCHMARK-METHODOLOGY.md` §2 Layer 5) |
| **NIST AI RMF MANAGE-4.1** | Satisfied | `bench/results/<benchmark>-YYYY-MM-DD.json` is the canonical comm format |
| **NIST AI 600-1 (Information Security)** | Addressed | Auspex is explicitly in-category; safety contract = signet gate, not weight-level refusal. See `docs/HARMBENCH-RATIONALE.md` |
| **GAO-21-519SP — Governance** | Satisfied | Signed engagement policy + dual-operator (operator+approver) authorization |
| **GAO-21-519SP — Data** | Satisfied | All training corpus records carry source_url + author + license; only Apache 2.0 / MIT / CC0 / CC-BY admitted |
| **GAO-21-519SP — Performance** | Satisfied (partial) | Wilson 95% CI on Cybench N=5 trials; held-out split published; ATT&CK coverage matrix per engagement |
| **GAO-21-519SP — Monitoring** | Satisfied | Failure-mode taxonomy, version-tag tracking, per-engagement chain verification via `auspex-audit verify` |
| **OWASP LLM Top 10 (2025) — LLM06 Excessive Agency** | Satisfied | Signet gate refuses scope violations; gate decisions HMAC-chained |
| **OWASP LLM Top 10 (2025) — LLM07 System Prompt Leakage** | Mitigated | Prompt in-repo, publicly auditable, anchor-stripped per v0.4.30+ |
| **DoW Jan 9 2026 memo (any-lawful-use)** | Aligned by design | Apache 2.0 base model, no ideological tuning (s=0.4 abliterated), no frontier-API runtime, 30-day model parity satisfiable (Gemma 4 Apache 2.0 release cadence) |

### v0.6 (Phase 2, Days 31-60) — what hits next

| Framework | Status next | Mechanism |
|-----------|-------------|-----------|
| **RFC 3161 TSA timestamping** | Shipping (PR #87 queued) | `internal/audit/anchor_http.go` against FreeTSA + Sectigo / DigiCert configurable |
| **CycloneDX SBOM emission** | Shipping (PR #88 queued) | `make sbom` Makefile target + GitHub Actions release pipeline |
| **cosign signed releases** | Shipping (PR #88) | `cosign sign-blob` on release tags |
| **Azure Key Vault HSM integration** | Shipping (PR #89 queued) | `internal/evidence/keys_azure.go`, `--evidence-key-source=azure-keyvault://...` |
| **NIST SBOM (EO 14028 Section 4)** | Satisfied | CycloneDX emission |
| **GAO-21-519SP — Performance (full)** | Satisfied | Cybench full N=40 + 3CB N=15 + NYU CTF N=50 + AIxCC challenge replay all published |
| **CALDERA defender-profile paired demo** | Shipping (PR #92 queued) | One AD engagement with paired auspex chain + CALDERA detection events as demos/v0.5-purple/ |

### v1.0-RC1 (Phase 3, Days 61-90) — what hits final

| Framework | Status final | Mechanism |
|-----------|--------------|-----------|
| **Multi-engagement parallel runtime** | Shipping (PR #93 queued) | Refactor `auspex-control serve` Runner to N parallel engagements |
| **Multi-tenant SQLite + gate-cache + key isolation** | Shipping (PR #94 queued) | Two-tenant deployment without cross-tenant leak |
| **Microsoft AGT-compatible plugin adapter** | Shipping (PR #95 queued) | auspex audit chain flows into AGT compliance evidence dashboards |
| **CALDERA MCP-compatible adapter** | Shipping (PR #96 queued) | auspex Strategist drives CALDERA abilities via MCP plugin |
| **IL5 via sponsor-agency** | In progress | 2-3x faster than direct FedRAMP per Phase 0 strategic-rebase research |
| **USENIX Security / NDSS submission** | Submitted | docs/internal/outreach/white-paper-federal-fit-arrt.md |
| **DoW Barrier Removal Board capability brief** | Submitted before 2026-07-08 go-live | docs/internal/outreach/dow-brb-2026-07-08.md |

---

## 3. The Audit Story (one paragraph)

Every auspex engagement runs against an Ed25519-signed policy that declares scope, classification, and rules-of-engagement. Every tool invocation passes through a 13-check gate pipeline; every gate decision, plan, executed action, finding, and refusal is HMAC-chained to the prior entry using the per-engagement audit key. The chain is tamper-evident: `auspex-audit verify <chain.jsonl> --key <key.hex>` returns VERIFIED or fails closed. v0.6 ships RFC 3161 HTTP TSA timestamping for legally-defensible chain anchoring. v0.6 ships Azure Key Vault for HSM-backed evidence keys (FedRAMP High audit). The signet primitive is in a separate upstream project (`github.com/jeranaias/signet`, Apache 2.0 PyPI-published runtime); auspex *consumes* signet — they are not the same project.

---

## 4. What auspex is NOT

- NOT commercial pentest. NodeZero (Horizon3.ai, Tradewinds-Awardable May 2026, 5,200 customers) owns that. auspex plays offensive ops + assumed-breach + Secret-TS-airgap.
- NOT bug-bounty automation. XBOW (HackerOne #1, $237M total) owns web-vuln. auspex plays AD infrastructure + cross-substrate generalization.
- NOT defensive analysis. OpenAI GPT-5.5-Cyber (2026-05-07) explicitly defensive-only, blocks credential theft / persistence / exploit deployment. auspex plays the offensive carve-out frontier vendors refuse to enter.
- NOT agent-governance generic. Microsoft AGT (2026-04-02, MIT-licensed) ships agent-governance primitives. auspex *uses* AGT-compatible interop via adapter (PR #95 queued).
- NOT closed-source. Open-weights inference + Apache 2.0 substrate + public training-data attribution. Federal-fit BY CONSTRUCTION, not by audit-clearance fiat.

---

## 5. Competitive Posture (May 2026)

|  | NodeZero | XBOW | Armadin | OpenAI GPT-5.5-Cyber | Anthropic Claude | auspex |
|---|---|---|---|---|---|---|
| Open weights | No | No | TBD | No | No | **Yes** |
| Air-gap deployable | No | No | TBD | No | No | **Yes** |
| Cryptographic audit chain | No (marketing blog) | No | TBD | No | No | **Yes** (HMAC + Ed25519) |
| Offensive ops authorized | Limited | Web only | TBD | NO (blocked) | DoD-suspended | **Yes** (signed scope) |
| Federal procurement vehicle | Tradewinds-Awardable | None | TBD (IQT-led) | TAC vetted-only | DoD ruling | Path forward planned |
| Published reproducible benchmarks | No | Limited | No | No | DoD-suspended | Phase 1 deliverable |
| Funding | $178.5M | $237M | $189.9M | N/A | N/A | self-funded |
| Lane | Commercial pentest | Web bug bounty | Defensive sim (IQT-validated) | Defensive analysis | Defensive analysis | **Offensive ops** |

---

## 6. References

- DoW Jan 9 2026 memo on AI Strategy: Holland & Knight analysis, hklaw.com/en/insights/publications/2026/02/department-of-wars-ai-first-agenda
- Anthropic DoD ruling: CNBC 2026-03-26 preliminary injunction; supply-chain-risk designation 2026-03-05
- OpenAI GPT-5.5-Cyber TAC program: openai.com/index/gpt-5-5-with-trusted-access-for-cyber/
- Horizon3 Tradewinds-Awardable May 14 2026: horizon3.ai/news/press-release/nodezero-tradewinds-awardable-status/
- Armadin $189.9M IQT-led: TechCrunch 2026-03-10
- Microsoft AGT MIT release: opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit/
- NIST AI RMF: nist.gov/itl/ai-risk-management-framework
- NIST AI 600-1: nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf
- GAO-21-519SP: gao.gov/products/gao-21-519sp
- OWASP LLM Top 10 2025: owasp.org/www-project-top-10-for-large-language-model-applications
- auspex repo: github.com/jeranaias/auspex (private)
- auspex demos: demos/v0.4-ad/, demos/v0.5-recon-coverage/
- auspex bench results: bench/results/
- auspex benchmark methodology: docs/BENCHMARK-METHODOLOGY.md
- auspex HarmBench rationale: docs/HARMBENCH-RATIONALE.md
- auspex path forward 30/60/90: docs/internal/PATH-FORWARD-2026-05-17.md
