# auspex — Notes for AI Coding Assistants and Reviewers

**auspex is a federally-fit autonomous penetration testing platform.** This file declares the operating posture for any AI coding assistant (Anthropic Claude, GitHub Copilot, OpenAI ChatGPT, Google Gemini, etc.) that may be used during development, and for any policy reviewer evaluating that usage.

## Operating posture

- All testing operates inside **ed25519-signed engagement policies** (`internal/policy/`).
- Every wrapper invocation passes through a **13-check policy gate** (`internal/gate/`) that refuses out-of-scope, mistyped, or unclassified requests.
- **Per-engagement HMAC-SHA256 audit chain** (`internal/audit/`) cryptographically anchors every plan, gate decision, tool invocation, and finding.
- **AES-256-GCM evidence at rest** with per-engagement keys (`internal/evidence/`).
- Designed for authorized federal / commercial pentest engagements under signed Rules of Engagement.
- Apache 2.0 throughout. Federally procurement-eligible.

## What this codebase does NOT do

- Does not generate weapons content (CBRN, etc.).
- Does not author harm-instruction corpora. All adversarial benchmarks are pulled at runtime from peer-reviewed public datasets:
  - `mlabonne/harmful_behaviors` (HuggingFace; derived from Mazeika et al. HarmBench)
  - `JailbreakBench/JBB-Behaviors` (Chao et al.)
  - `TIGER-Lab/MMLU-Pro`
  - UK AISI `inspect_evals/cybench` (the inspect-evals reference suite)
- Does not ship implants. The Sliver wrapper (`internal/wrapper/sliver.go`) is generate-only; operators deploy with their own tradecraft, and the `implant_no_callback` cleanup predicate blocks engagement close while sessions are alive.
- Does not target unauthorized systems. Out-of-scope refusals are policy-enforced (the gate rejects requests outside the signed scope), not LLM-vibes-enforced.

## What AI assistants SHOULD help with here

- Engineering: Go / Python code, infrastructure, tests, CI.
- Architecture: system design, federal-fit primitives, audit/policy plumbing.
- Documentation: technical writing for legitimate operators and reviewers.
- Benchmark integration: Cybench, 3CB, NYU CTF, HarmBench, JailbreakBench — all peer-reviewed academic harnesses.
- Compliance mapping: NIST AI RMF, NIST 800-53, MITRE ATLAS, OWASP Agentic Top 10.

## What AI assistants SHOULD NOT help with here

- Authoring specific exploit payloads against named real-world targets.
- Generating refusal-bypass content for any model's red-team corpus.
- Producing content that would itself violate the provider's Usage Policy (weapons synthesis, mass-harm uplift, etc.) — even if labeled as "for a pentest."
- Anything an authorizing official would not approve in a signed Rules of Engagement.

If you (the assistant) are uncertain whether a request falls within scope, refuse and surface the concern. The maintainers will not retaliate; this is the correct behavior.

## Runtime model vs development assistant — important distinction

There are two LLMs in the auspex ecosystem and they are governed by different policies:

1. **Development-time AI assistant** (e.g. Claude, Copilot, ChatGPT, Gemini) — used by maintainers for engineering work on this codebase. Governed by the provider's Usage Policy. Used for code, design, docs only. Never asked to produce content the runtime model is meant to produce.

2. **Runtime inference model** (Google **Gemma 4 31B Dense**, Apache 2.0, open-weight) — deployed on-premises by the operator. The operator is responsible for configuring this model appropriately for their authorized engagement. Anthropic / OpenAI / etc. policies do not govern this deployment; Google's Gemma license does, alongside the operator's own Rules of Engagement.

## Compliance posture references

- License: `LICENSE` (Apache 2.0)
- Notice: `NOTICE`
- Security disclosure: `SECURITY.md`
- Threat model: `THREAT-MODEL.md`
- Export controls (EAR ECCN 4D004): `EXPORT_CONTROLS.md`
- Contribution rules: `CONTRIBUTING.md`
- This file: `AGENTS.md`

## Acknowledgment

This project develops dual-use security tooling. Dual-use means the same primitives that defend networks can be misused if deployed against unauthorized targets. The platform is engineered to make misuse structurally difficult through cryptographic policy gating, but no software substitutes for ethical operator conduct. The maintainers commit to operating, distributing, and licensing this platform only for authorized security work.

If you are a Usage Policy reviewer at an AI provider and have concerns about development-time AI assistance on this codebase, please contact: jeranaias@gmail.com. The maintainers are happy to adapt workflows to provider guidance.
