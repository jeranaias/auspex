# Auspex — Federal-Fit Autonomous Red Team

**For:** Senior federal procurement / Authorizing Official audience
**Repo:** github.com/jeranaias/auspex (private)
**Status:** v0.4.31 live on customer-owned hardware (rigrun-elite). **First autonomous Active Directory takeover captured 2026-05-16** (engagement `eng-2026-0516-ad-v32`, tag `v0.4.29-first-autonomous-ad-takeover`, chain HMAC-VERIFIED). **Strict-autonomy validation captured under hint-stripped goal text** (engagement `eng-2026-0516-ad-v37`, tag `v0.4.29-strict-autonomy-validated`, 50 tool calls, 9m12s). **Cross-substrate generalization ablation series complete** — five engagements against the Orange-Cyberdefense GOAD-Light lab, per-layer anchor attribution with cryptographic receipts (PRs #80, #81). v0.5 (Federal Edition substrate — HSM, RFC 3161 anchoring, SBOM+cosign) ETA Day 42.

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

## Proof point — cross-substrate generalization ablation (May 16-17, 2026)

After v32-v37 (7/7 captures on the training lab), the immediate
question was: *does this transfer to a substrate auspex was not
trained for?* The answer ran against **Orange-Cyberdefense GOAD-Light**,
the same lab Horizon3.ai NodeZero solved in 14 min on Aug 14, 2025 —
and the same lab Happe & Cito's "cochise" academic prototype (arXiv
2502.04227) used as a benchmark.

Five engagements, each HMAC-VERIFIED, each replayable:

| Run | Stack | Chain rows | impacket calls | Refusals | Distinct anchors |
|---|---|---|---|---|---|
| `eng-...v1` | v0.4.29 (training stack) | 707 | 11 | n/a | n/a |
| `eng-...v3` | v0.4.30 prompt anchor-strip (PR #80c1) | 382 | 19 | 0 | n/a |
| `eng-...v4` | + runtime cred-grounding gate (PR #80c2) | 926 | 19 | 16 | 4 |
| `eng-...v5` | + RAG anchor-strip filter (PR #81) | 1004 | **3** | 14 | **2** |

No flag was captured on the GOAD substrate. **That is the honest
result, and the per-layer attribution is the deliverable.** Each
layer's contribution to anchor-attempt reduction is measured against
cryptographic receipts:
- **Prompt sanitization** alone breaks verbatim copying but
  surfaces LoRA-shape variants.
- **Runtime credential-grounding gate** eliminates wrapper-bypass
  (impacket calls dropped via refusal-replan cycle).
- **RAG anchor-strip** removes the "AD takeover canonical chain
  (EXAMPLE.LOCAL)" retrieval that injected lab specifics into every
  replan. Demonstrated by 84% impacket-call reduction (19 → 3) and
  halving of distinct anchor literals (4 → 2) between v4 and v5.

The two surviving anchor literals (`svc_ad`, `password123`) are pure
LoRA artifacts — they no longer appear in the system prompt OR the
filtered RAG retrieval pool. That isolates the LoRA layer as the
next anchor source for Phase C (retraining on anchor-stripped
corpus, target `v0.4.32`).

**Federally-fit framing — the negative result is the deliverable.**
Vendor "trust us, our model is robust" is unfalsifiable. Auspex
publishes the substrate it was trained for, the substrate it was
NOT trained for, what happened on each, attributed per layer, with
HMAC-verified per-engagement keys an AO can replay. Federal
reviewers can confirm every number above by running
`auspex-audit verify` against the chain bundles in
`demos/v0.4-goad/`. **No published competing system has produced an
equivalent cross-substrate disclosure.** Horizon3.ai NodeZero's own
arxiv paper (Prinos et al. 2605.03034, §Experiment 2) acknowledges
their published evaluation is single-substrate and that Haiku 4.5
stalls at a suboptimal floor on 21/40 runs — the same failure class
auspex disclosed here with attribution.

## v0.5 federal-fit roadmap (Days 22-42)

- **HSM key registry** — Azure Key Vault first integration (FedRAMP High path), AWS CloudHSM + YubiHSM in v0.6.
- **RFC 3161 HTTP TSA** — third-party-anchored timestamps on audit chain entries. FreeTSA default, Sectigo / DigiCert configurable.
- **SBOM + cosign** — CycloneDX SBOM emission, every release artifact cosign-signed.
- **Mycelium scaffold** — classification-aware routing primitive (UNCLASS cloud-anchored OK; SECRET+ enclave-only).
- **Tag `v0.5.0`** = "Federal Edition substrate." IL5-deployable, HSM-backed, RFC 3161-anchored.

## Ask

Intro path to a federal pilot conversation. Carahsoft / DIU / DARPA I2O are the warm channels. Current benchmark scores in `bench/results/`. Live demo available on request.

**Contact:** Jesse Morgan, GitHub `jeranaias`. Operator-touch for all external sends.
