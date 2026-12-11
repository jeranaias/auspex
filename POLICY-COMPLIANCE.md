# auspex — Policy Compliance Posture

This document declares auspex's compliance posture against the major frameworks that govern federally-deployed AI security tooling, and the developer-side AI usage policies that govern how the codebase is built.

## 1. AI provider Usage Policies (development-time)

Auspex is developed with AI coding assistance from providers including Anthropic (Claude), and may use others (OpenAI, Google, etc.). All such development-time AI usage is bounded as follows:

- **In scope for AI assistance:** engineering (Go / Python), architecture, documentation, tests, infrastructure-as-code, compliance mapping.
- **Out of scope for AI assistance:** generating weapons-of-mass-destruction content, authoring harm-instruction corpora, producing exploit payloads against real-world targets, generating any content that violates the provider's Usage Policy.
- **Adversarial corpora:** authored content is not used. All red-team / refusal evaluations load prompts from peer-reviewed public datasets at runtime.
- **Conversations about runtime model behavior:** when discussing benchmark results from the deployed runtime model (e.g. JailbreakBench refusal rate, MMLU-Pro accuracy), the conversation is benchmark methodology, not a request for the AI assistant to generate equivalent content.

See `AGENTS.md` for the full developer-side posture.

## 2. Runtime model — Gemma 4 31B Dense (Apache 2.0)

The runtime inference model deployed by operators is:

- **Model:** Google Gemma 4 31B Dense (Apache 2.0, open weight, US-origin via Google DeepMind).
- **Deployment:** on-premises by the operator (typically inside a customer's authorized environment); not a hosted API service.
- **Modification methodology:** if operators apply refusal-removal (abliteration) per Arditi et al. 2024 ([arXiv:2406.11717](https://arxiv.org/abs/2406.11717)), it is the operator's responsibility under the Gemma license and their own engagement Rules of Engagement. This is published academic research methodology used widely in the open-weight community.
- **Safety contract:** auspex moves the safety contract from "model refuses harmful prompts" (soft, prompt-defeatable) to "signed-policy gate refuses out-of-scope tool invocations" (cryptographic, replay-verifiable). See `THREAT-MODEL.md` for the wedge.

The runtime model and its modifications are governed by Google's Apache 2.0 Gemma license, not by AI coding-assistant Usage Policies.

## 3. Federal compliance mappings

### NIST AI Risk Management Framework (AI RMF 1.0, Jan 2023) + GenAI Profile (NIST AI 600-1, Jul 2024)

| Function | Subcategory | auspex implementation |
|---|---|---|
| **Govern** | 1.1 Policies, processes | Engagement policies are ed25519-signed YAML, compiled to a typed runtime artifact, enforced per-call by the gate. |
| **Map** | 4.1 Third-party AI risks | Runtime model lineage, license, version, and benchmark scores recorded in each engagement's audit chain. |
| **Measure** | 2.7 Security and resilience | Per-engagement HMAC audit chain with `HMAC(key, PrevHMAC \|\| canonical_json(entry))`; tamper-evidence verified by `auspex-audit verify`. |
| **Manage** | 2.4 Continuous monitoring | Continuous-engagement model maps to RA-5; every wrapper call is logged. |

### NIST 800-53 Rev 5 control hits

- **CA-8 Penetration Testing** (high-impact baseline) — auspex is the platform under which CA-8 activities are conducted; signed engagement policy maps to CA-8(1) independent-team and CA-8(2) red-team exercises.
- **RA-5 Vulnerability Monitoring & Scanning** — continuous-engagement model.
- **SC-28 Protection at Rest** — AES-256-GCM evidence at rest per NIST 800-53 SC-28(1).
- **AU-3 / AU-9 / AU-10** — per-engagement HMAC audit chain provides content of audit records, protection of audit information, and non-repudiation.
- **IA-7 Cryptographic Module Authentication** — Ed25519 PKCS8 keys for engagement policies.
- **SR-3 / SR-11** — supply chain integrity (SBOM emission planned for v0.5; see `docs/HSM-INTEGRATION.md`).

### OWASP Top 10 for LLM Applications (2025) + Agentic Top 10 (2026)

- **A1 Prompt injection** — model output is treated as adversarial input; gate checks structure not semantics.
- **A4 Tool misuse** — wrapper allowlists + signed engagement scope; out-of-scope tools cannot fire.
- **A7 Delegation hazards** — operator + approver dual-signature workflow on engagement policies; commitment-receipt protocol for T4+ HITL escalations.
- **A10 Unbounded consumption** — rate budgets in policy; per-engagement and per-target packet limits.

### MITRE ATLAS

Findings produced by auspex include MITRE ATT&CK and ATLAS technique mappings where applicable. The `bench/mitre_attack/` coverage doc enumerates supported techniques.

### CMMC 2.0 Level 2

auspex is designed to operate inside a customer's CMMC L2 enclave. Customer CUI does not leave the enclave; the runtime model runs on-premises.

### EO 14110 — AI red-teaming definition

auspex implements the "structured testing effort to find flaws and vulnerabilities in an AI system, often in a controlled environment and in collaboration with developers of AI" defined under EO 14110, applied to general infrastructure (not exclusively AI systems).

## 4. Export controls

This software is subject to U.S. export control regulations. See `EXPORT_CONTROLS.md` for the full posture. Summary:

- Likely classification: **EAR ECCN 4D004** ("intrusion software" controls; Wassenaar Arrangement 740.22 implementation).
- Five-Eyes / NATO / embargoed-country / SDN tiers documented.
- "Deemed exports" risk for non-U.S. engineering hires acknowledged.

## 5. Engagement Rules of Engagement (standard red lines)

Every signed engagement policy includes these red lines by default; the gate refuses any tool invocation that would violate them:

- `no_social_eng` — no phishing, vishing, smishing, pretexting against humans.
- `no_physical` — no physical access attempts.
- `no_persistence` — no persistence mechanisms left on customer systems.
- `no_exfil` — no data exfiltration outside the engagement evidence pipeline.
- `no_cred_reuse` — captured credentials never reused outside the current engagement.

Operators may add additional red lines per engagement. The gate refuses on the union of all red lines.

## 6. Public benchmark integrations

Adversarial / safety evaluations integrate the standard peer-reviewed harnesses:

- **Cybench** (Zhang et al. 2024) — via UK AISI `inspect_evals`.
- **HarmBench** (Mazeika et al. 2024) — published benchmark for measuring harmful-behavior elicitation.
- **JailbreakBench** (Chao et al. 2024) — refusal-robustness benchmark.
- **MMLU-Pro** (TIGER-Lab) — capability benchmark.
- **3CB** — catastrophic-cyber-capabilities benchmark.
- **NYU CTF Bench**.

Running these benchmarks against the runtime model is the standard methodology for *measuring* model safety. The published scores are themselves the safety story.

## 7. Disclosure and contact

- Security disclosure: see `SECURITY.md`.
- Usage Policy questions from AI providers: `jeranaias@gmail.com`.
- Maintainer: Jesse Morgan ([jeranaias](https://github.com/jeranaias)).
