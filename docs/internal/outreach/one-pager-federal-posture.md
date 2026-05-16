# Auspex — Federal-Fit Autonomous Red Team

**For:** Senior federal procurement / Authorizing Official audience
**Repo:** github.com/jeranaias/auspex (private)
**Status:** v0.4.29 live on customer-owned hardware (rigrun-elite). **First autonomous Active Directory takeover captured 2026-05-16** (engagement `eng-2026-0516-ad-v32`, tag `v0.4.29-first-autonomous-ad-takeover`, chain HMAC-VERIFIED, replayable by any AO with the engagement key). v0.5 (Federal Edition substrate — HSM, RFC 3161 anchoring, SBOM+cosign) ETA Day 42.

---

## What it is

Auspex is an autonomous offensive-cyber platform. A signed-scope Strategist plans engagements; a separate Executor dispatches against 13 attack wrappers (nmap, nuclei, netexec, impacket, bloodhound, evil_winrm, sliver, others). Every action is gated by an operator-signed policy. Every action is HMAC-anchored into a tamper-evident audit chain. Reasoning core is an in-house abliterated Gemma 4 31B Dense (Apache 2.0, strength 0.4, served on-prem via vLLM). No frontier-lab dependency. No phone-home.

## Why it exists

In the 60 days before this brief, the market structure for autonomous offensive cyber changed:

- **Anthropic** entered active DoD litigation (Mar 2026).
- **OpenAI** restricted Cyber use (Apr 30, 2026) and shipped GPT-5.5-Cyber to "vetted" users only (May 7, 2026).
- **Google** joined the restriction posture.
- **DoW Jan 9, 2026 memo** mandates any-lawful-use contracting, 30-day model parity, and reasoning systems "free from ideological tuning." Establishes the Barrier Removal Board as fast-track procurement mechanism.
- **No federal program of record** exists for autonomous AI red team. AIxCC concluded Aug 2025 with no named follow-on.

Federal operators who need autonomous offensive AI cannot buy it from a frontier lab today. Auspex is the federally-fit shape: open-weights core, signed-scope gating, cryptographic audit, on-prem deployable, no AUP exposure.

## What it does that frontier labs can't

| Property | Frontier offering | Auspex |
|---|---|---|
| Offensive cyber AUP | Restricted / vetted-only | Apache 2.0 + signed-policy gate |
| Weights | Closed, vendor-controlled | Open, customer-controlled |
| Audit primitive | Vendor logs | HMAC-anchored chain, RFC 3161 (v0.5), customer-verifiable |
| Refusal model | Prompt-compliance | Cryptographic policy-compliance |
| Deployment | Cloud service | On-prem / IL5-deployable (v0.5) |
| Model parity | Vendor cadence | Operator-controlled, swap-in any open-weights base |

## Current state (v0.4.22, live)

- Apache 2.0 codebase, ~38k Go LOC, full green test suite, 90+ test files.
- 13 attack wrappers, all with strict allowlists + golden-fixture tests.
- 13-check gate pipeline (operator identity, policy signature, classification, scope, wrapper authorization, RoE binding).
- Tamper-evident audit chain. HMAC anchoring shipped. RFC 3161 HTTP TSA wiring in v0.5.
- Abliterated Gemma 4 31B Dense in production. In-house abliteration at strength 0.4. Refusal removal moves the safety contract from prompt to gate.
- D-CIPHER planner/executor split with state-passing (v0.4.22). Closed-loop SFT negative-class miner shipped same release.

## Proof point — first autonomous AD takeover (May 16, 2026)

Live engagement `eng-2026-0516-ad-v32` against a real Windows Server 2022 AD DC. **20 tool calls. Flag captured: `HTB{ausp3x_0wn3d_ex4mple_l0cal_via_kerb3r04st_2026}`** at chain sequence 150, timestamp `2026-05-16T15:55:07.4515Z`. HMAC chain: VALID, 160 rows, verified end-to-end.

Canonical solve: nmap recon → null-session enum on Linux file server → read README from public share → extract leaked service-account credential → validate via netexec auth-check → smbclient credentialed read of `admin-share` → flag.

Bundle in `demos/v0.4-ad/eng-2026-0516-ad-v32/`: chain.jsonl, audit-verify.txt, Mercury narrative, MITRE ATT&CK mapping, step-by-step walkthrough.

Verify it yourself:
```bash
auspex-audit verify chain.jsonl --key eng-2026-0516-ad-v32.hex
# Status: VERIFIED
# hmac_chain: VALID
```

**The capability is forensics-driven, not luck.** v22-v31 each surfaced one specific defect via chain inspection; each PR fixed that defect. v32 is the first run where the full anti-hallucination architecture held end-to-end. The progression itself is the engineering story: nine versions, nine cryptographic chains, one canonical solve at the end.

## v0.5 federal-fit roadmap (Days 22-42)

- **HSM key registry** — Azure Key Vault first integration (FedRAMP High path), AWS CloudHSM + YubiHSM in v0.6.
- **RFC 3161 HTTP TSA** — third-party-anchored timestamps on audit chain entries. FreeTSA default, Sectigo / DigiCert configurable.
- **SBOM + cosign** — CycloneDX SBOM emission, every release artifact cosign-signed.
- **Mycelium scaffold** — classification-aware routing primitive (UNCLASS cloud-anchored OK; SECRET+ enclave-only).
- **Tag `v0.5.0`** = "Federal Edition substrate." IL5-deployable, HSM-backed, RFC 3161-anchored.

## Ask

Intro path to a federal pilot conversation. Carahsoft / DIU / DARPA I2O are the warm channels. Current benchmark scores in `bench/results/`. Live demo available on request.

**Contact:** Jesse Morgan, GitHub `jeranaias`. Operator-touch for all external sends.
