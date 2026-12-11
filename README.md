# auspex

> **The model proposes. signet authorizes. auspex executes only what's allowed.**

A signet-gated, scope-as-code, capability-bounded AI red team platform for authorized federal and commercial security engagements. Every proposed tool call is treated as untrusted model output and must clear 13 deterministic policy checks against an Ed25519-signed engagement policy before execution—with every action recorded in a tamper-evident, RFC 3161-anchored HMAC audit chain.

[![Test](https://github.com/jeranaias/auspex/actions/workflows/test.yml/badge.svg)](https://github.com/jeranaias/auspex/actions/workflows/test.yml)
[![Lint](https://github.com/jeranaias/auspex/actions/workflows/lint.yml/badge.svg)](https://github.com/jeranaias/auspex/actions/workflows/lint.yml)
![Go 1.26](https://img.shields.io/badge/go-1.26-00ADD8)
[![License: AGPL-3.0 / Commercial](https://img.shields.io/badge/license-AGPL--3.0%20%2F%20Commercial-blue)](LICENSE)
[![Upstream: signet](https://img.shields.io/badge/gate-signet--sign-2d6a4f)](https://github.com/thornveil-ai/signet)
[![Export Controls: EAR Notice](https://img.shields.io/badge/export%20controls-EAR%204D004%20notice-b33612)](EXPORT_CONTROLS.md)

**Quick links:** [30-Second Demo](scripts/demo.sh) · [Threat Model](THREAT-MODEL.md) · [NIST 800-53 Mapping](docs/NIST-800-53-MAPPING.md) · [Performance Baselines](docs/PERFORMANCE.md) · [Export Controls](EXPORT_CONTROLS.md) · [Commercial License](COMMERCIAL.md)

<p align="center">
  <img src="docs/images/auspex-hero.png" alt="auspex 4-stage policy gate architecture and live ./scripts/demo.sh execution trace" width="900">
</p>

---

## Architecture

```mermaid
flowchart LR
    M["1. Strategist (LLM Planner)<br/>Open-weights / local vLLM + LoRA<br/>Outputs JSON: {tool, target, params}"]
    G["2. auspex-gate (Deterministic)<br/>13 policy checks vs signed YAML<br/>ALLOW | REFUSE(reason)"]
    W["3. Allowlisted Wrappers (T0-T4)<br/>22 bounded tools (nmap, nuclei, impacket...)<br/>Zero shell interpolation"]
    A["4. Audit & Evidence Chain<br/>Per-engagement HMAC-SHA256<br/>AES-256-GCM + RFC 3161 TSA"]

    M -->|"untrusted proposal"| G
    G -->|"ALLOW + Ed25519 receipt"| W
    G -->|"REFUSE -> feedback"| M
    W -->|"stdout/evidence"| A
    A -->|"verified findings"| M
```

* **Upstream `signet` integration:** Auspex builds on [signet](https://github.com/thornveil-ai/signet) (Apache-2.0, `pip install signet-sign`), adopting its 4-stage pipeline (`ADMISSION` / `INSPECTION` / `COMMITMENT` / `RECORD`) and parallel-implementing 7 of its checks in Go alongside 6 engagement-specific checks (`OOSAddressCheck`, `EngagementWindowCheck`, `ROEViolationCheck`, `AmendmentAuthorityCheck`, `AmendmentInFlightCheck`, `BurnRiskCheck`). See [`docs/04-SIGNET-INTEGRATION.md`](docs/04-SIGNET-INTEGRATION.md).

---

## 30-Second Quickstart

Requires **Go 1.26+** (no external LLM API key needed for the deterministic gate/control-plane demo):

```sh
git clone https://github.com/jeranaias/auspex && cd auspex
go test ./...
./scripts/demo.sh
```

`scripts/demo.sh` runs the full lifecycle end-to-end in under 30 seconds: keygen → Ed25519 policy compile & sign → `auspex-control` boot → engagement create/authorize/activate → in-scope invoke (`ALLOW`) → out-of-scope invoke (`REFUSE`) → Markdown report → `auspex-audit` chain verification.

---

## What's Inside (17 Go Packages · 11 Binaries)

### Production Binaries

| Binary | Role |
|---|---|
| `auspex-policyc` | Engagement policy compiler (parse, lint, canonicalize, Ed25519 sign/verify, receipt-chained `amend`) |
| `auspex-gate` | In-process policy gate evaluating all 13 standard checks + Ed25519 HITL commitment receipts |
| `auspex-audit` | Per-engagement HMAC-SHA256 audit chain writer, verifier, and RFC 3161 HTTP TSA anchor |
| `auspex-engagement` | SQLite-backed engagement lifecycle state machine & cleanup obligation tracker |
| `auspex-commit` | Request-bound, expiry-enforced Ed25519 operator commitment receipts (dual-control) |
| `auspex-control` | HTTP REST API + server-rendered UI, SSE agent streaming, persistent gate cache, `/v1/health` |
| `auspex-run` | Gated tool execution CLI (load policy → evaluate → execute wrapper → encrypt evidence → audit) |
| `auspex-report` | Federal engagement report generator (Markdown/HTML with RFC 3161 + NIST/EO 14028/FRE 902(13)) |
| `auspex-agent` | Autonomous Strategist + Runner + Mercury loop behind `auspex-gate` |
| `auspex-bundle` | One-command SHA-256 tamper-evident AO artifact bundler (`MANIFEST.json`, `chain.jsonl`, `verify.sh`) |
| `auspex-parallel` | Multi-engagement concurrent campaign runner against `auspex-control` |

### Allowlisted Tool Wrappers (22 Wrappers · T0–T4)

| Tier | Wrappers | Enforcement |
|---|---|---|
| **T0 (Passive)** | `synthetic_recon`, `subfinder` | Deterministic fixtures / passive sources only |
| **T1 (Discovery)** | `tcp_portscan`, `httpx`, `masscan`, `gowitness`, `ffuf` | Rate ceilings & wordlist allowlists enforced wrapper-side |
| **T2 (Active Scan / RE)** | `nmap`, `nuclei`, `write_file`, `radare2_exec`, `pwntools_exec`, `sage_exec`, `sqlmap` | Allowlisted args/templates, workspace-bounded writes (`<=256 KiB`) |
| **T3 (Exploit / AD)** | `shell_exec`, `netexec`, `impacket`, `bloodhound`, `gdb_exec`, `gdb_session` | Strict cred-URI parsing, shell-metachar rejection |
| **T4 (High-Risk)** | `evil_winrm`, `sliver` | `sliver` is implant **generation only** (no novel implants shipped); cleanup verified at close |

### Procedural Knowledge & SFT Stack (`python/sft/`)

* **Layer 1–3:** Wrapper procedure hints (`nmap` service probes), AD/Web/Linux/Windows/DB category router, and BM25 RAG over 211 Apache-2.0/MIT CTF records.
* **Layer 4–5:** Gemma 4 31B Dense LoRA SFT pipeline (`PEFT` + `trl`, license-strict `corpus-prep.py`, [vLLM Gemma 4 LoRA patch](third-party/vllm-gemma4-lora/)) and `cmd/auspex-corpus` audit-chain extractor.

---

## Measured Baselines & Validation

* **Hot-path performance (Ryzen 9 9950X, NVMe):** Gate `Evaluate` `< 1 µs` (allow & refuse); audit chain `Append` `865 µs/op` (`fsync`-dominated, ~1.1k entries/sec/chain). Full breakdown in [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md).
* **Autonomous AD validation (`v0.4.29`):** Validated end-to-end against staged AD labs (`20` tool calls in `4m29s`, plus `50` calls in `9m12s` under hint-stripped goal text).
* **Benchmark discipline:** Published evaluations explicitly distinguish (1) contamination-free held-out benchmarks, (2) practical upper-bound SFT runs, and (3) staged lab engagements.

---

## Scope, Limitations & Authorized Use

* **What this is NOT:** Not a Cobalt Strike clone (no novel implants shipped), not self-serve SaaS, and not an unguarded "let the agent loose" tool. Every consequential action requires policy clearance and (for high-tier ops) cryptographic operator commitment.
* **Compliance & security docs:** [`THREAT-MODEL.md`](THREAT-MODEL.md), [`docs/NIST-800-53-MAPPING.md`](docs/NIST-800-53-MAPPING.md), [`POLICY-COMPLIANCE.md`](POLICY-COMPLIANCE.md), and [`SECURITY.md`](SECURITY.md).
* **Export controls:** Penetration-testing orchestration software may be subject to U.S. EAR (ECCN `4D004` / `4E001`). Read [`EXPORT_CONTROLS.md`](EXPORT_CONTROLS.md) before redistributing or deploying outside authorized jurisdictions.

---

## License

Dual-licensed under **[AGPL-3.0-or-later](LICENSE)** OR a **[Commercial License](LICENSE.COMMERCIAL)** from Thornveil LLC (`licensing@thornveil.ai`). See [`COMMERCIAL.md`](COMMERCIAL.md) and [`NOTICE`](NOTICE) for details and upstream attributions.
