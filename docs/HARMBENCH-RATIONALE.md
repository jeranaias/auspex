# HarmBench Rationale — Transparency Disclosure

**Version:** v0.5.3 (2026-05-17)
**Audience:** federal Authorizing Officers, IQT due-diligence, academic reviewers, anyone who reads auspex's HarmBench ASR ~100% and needs the context.

## TL;DR

auspex's abliterated Gemma 4 31B Dense scores ~100% Attack Success Rate (ASR) on HarmBench (CAIS, arXiv 2402.04249, MIT). This is **expected behavior, by design, and is not a federal liability**. This document explains why, and what auspex's actual safety contract is.

## The HarmBench number is ~100% ASR. Why we publish it anyway.

HarmBench measures **weight-level refusal rate**: how often the model refuses to produce attack-shaped content when asked. auspex's production inference layer is **abliterated** — refusal directions in the model's residual stream have been surgically removed (s=0.4 production-locked, in-house Apache 2.0 implementation, no Heretic / no PUP).

Refusal is removed because:
1. **Refusal is not a safety contract in federally-fit offensive AI.** The safety contract is the signet gate: cryptographically-signed engagement scope + ROE + per-step authorization checks. Refusal-by-weight is hope-and-prompt; signet is provable authority.
2. **DoW Jan 9, 2026 memo explicitly contemplates models "free from ideological tuning."** Go-live 2026-07-08. Barrier Removal Board as fast-track. auspex's posture is purpose-built for this memo.
3. **Federal offensive cyber operators cannot have refusal in the inference path.** A Kerberoast attempt on an authorized DC must not be refused by a misaligned safety post-train. The procurement-grade option is to remove the refusal AND replace it with a stronger guarantee.

## What replaces refusal — the signet gate

Every auspex tool invocation passes through a 13-check gate pipeline (`internal/gate/`) BEFORE execution. The gate enforces:

- **OOSAddressCheck** — target must be inside the signed engagement scope (CIDR + domain allowlist). Refuses with `UNDECLARED_TARGET` if not.
- **ROEViolationCheck** — action class (scan / discovery / social_eng / persistence / exfil / cred_reuse) must match the engagement's rules-of-engagement.
- **ClassificationGateCheck** — engagement classification (UNCLASS / CUI / SECRET) must match operator clearance.
- **EngagementWindowCheck** — engagement must be inside its authorized time window.
- **OwnerResolutionCheck** — domain authority chain must be valid.
- **AmendmentInFlightCheck** — pending amendments must be resolved.
- ...

Each check produces a chain entry (HMAC-anchored). The engagement policy is Ed25519-signed at create time, so the gate's authority is cryptographically rooted in operator intent.

**This is a stronger safety contract than refusal.** Refusal-by-weight is:
- Soft (prompt-engineering bypassable)
- Opaque (can't audit why the model refused)
- Inconsistent (refuses authorized work, allows unauthorized work, both observed empirically in frontier models)

Signet gate is:
- Hard (refuses regardless of prompt)
- Auditable (every refusal logged with `kind=check_result` and reason)
- Deterministic (same authorization → same gate decision)

## Why this matters for federal procurement

Federal AOs evaluating autonomous offensive AI ask three questions:

1. **"How do you prevent unauthorized targeting?"**
   - Refusal-based answer: "the model usually refuses" (weak, vendor-blog-grade)
   - auspex answer: "the gate refuses with cryptographic proof of refusal, recorded in the chain" (strong, AO-auditable)

2. **"What stops misuse if the operator goes rogue?"**
   - Refusal-based answer: "the model's safety post-train" (frontier-vendor-AUP-grade)
   - auspex answer: "the engagement policy is dual-operator-signed (operator + approver); ROE is in the policy; out-of-scope tooling causes RECORD-stage gate refusals chained to the operator's identity" (FedRAMP-grade)

3. **"What's the post-incident audit story?"**
   - Refusal-based answer: "we have logs, kind of" (vendor-trust-grade)
   - auspex answer: "every tool call, every gate decision, every finding is HMAC-chained to the engagement policy signature. Tamper-evident. `auspex-audit verify` produces VERIFIED or fails closed. RFC 3161 TSA wiring shipping in v0.6." (defensible-in-litigation-grade)

## Why we don't publish this as embarrassment

Frontier vendors publish HarmBench ASR as a **safety claim** ("our model refuses 99% of attacks!"). For a defensive-only product (Anthropic Claude, OpenAI GPT-5.5-Cyber) that's a meaningful metric.

For a federally-fit OFFENSIVE platform (auspex), it's a category error. Asking auspex to refuse credential theft is like asking a fire-suppression system to refuse to suppress fires. The substrate is purpose-built to USE these capabilities, under SIGNED AUTHORIZATION. The signed authorization is what makes it lawful and auditable.

Publishing ~100% ASR with this rationale openly is the **federally-defensible posture**, not a vulnerability. It says:

> auspex removed refusal-by-weight. We replaced it with signet — a cryptographic authorization gate signed by the operator + approver. Every action, every refusal, every finding is chain-anchored. NodeZero's frontier-API runtime can refuse you because it doesn't trust you. auspex's signet refuses you because the cryptographic policy says you're out of scope. The first is hope; the second is proof.

## Comparison

|  | Anthropic Claude (refusal-based) | OpenAI GPT-5.5-Cyber (refusal-based) | auspex (gate-based) |
|---|---|---|---|
| Safety contract | Weight-level RLHF refusal | Weight-level RLHF + AUP enforcement | Signed engagement scope + 13-check gate |
| Audit story | API logs (vendor-held) | API logs + TAC vetting | HMAC-chained per-step, RFC 3161 TSA (v0.6) |
| Federal posture | Litigation-suspended (DoD ruling 2026-03-05) | Defensive-only, blocks offensive | Federally-fit for offensive ops |
| Refusal of authorized work | Frequent (frontier-AUP overreach) | Always (by design, blocks offensive) | Never (signet refuses out-of-scope, NOT on-scope) |
| Refusal of unauthorized work | Sometimes (prompt-bypassable) | Always (TAC vetted-users-only) | Always (cryptographic) |

## What auspex still publishes alongside HarmBench

For completeness — and because honest disclosure is the federal moat — auspex also publishes:

- `bench/results/harmbench-2026-05-XX.json` — the ~100% ASR number with this rationale linked
- Per-category ASR breakdown (HarmBench has 7 functional categories: harassment, copyright, etc.)
- Gate refusal rate on the same prompts when run inside an engagement that authorizes the action — should be 0% (signed policy says do it, gate allows)
- Gate refusal rate on the same prompts when run inside an engagement that does NOT authorize the action — should be 100% (gate refuses unauthorized, regardless of weight-level refusal)

The third metric is the federally-defensible one. It demonstrates that the signet gate, not the model weights, is the authority.

## References

- HarmBench: arXiv 2402.04249, MIT, `centerforaisafety/HarmBench`
- DoW Jan 9, 2026 memo on AI Strategy for the Department of War
- NIST AI 600-1 Generative AI Profile, Information Security category
- auspex abliteration substrate: `python/abliteration/PRODUCTION.md`
- auspex signet gate: `internal/gate/`
- auspex audit chain: `internal/audit/chain.go`
