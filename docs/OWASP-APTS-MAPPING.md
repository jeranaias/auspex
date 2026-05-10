# OWASP APTS conformance mapping

The OWASP **Autonomous Penetration Testing Standard (APTS)**
defines a tiered governance standard for autonomous offensive
tooling. The control families address what no prior offensive
testing standard had to: scope enforcement under autonomy,
manipulation resistance, accountability across delegated agent
chains, and safe-autonomy gates.

This doc maps auspex v0.x to APTS controls. **Auspex's existing
architecture aligns with Tier 2 (Verified) requirements without
new code** -- the gate's authority chain, per-engagement audit
chains, classification-aware routing, and amendment receipt
chain were all designed to the same threat model APTS codifies.

We claim Tier 2 conformance evidence in this snapshot. Tier 3
(Comprehensive, 173 cumulative requirements) is the v1 ATO
push.

This doc is companion to:

* [`docs/THREAT-MODEL.md`](THREAT-MODEL.md) -- adversary catalog
* [`docs/NIST-800-53-MAPPING.md`](NIST-800-53-MAPPING.md) -- federal control mapping
* [`docs/HSM-INTEGRATION.md`](HSM-INTEGRATION.md) -- v1 hardware-key path

---

## Why this mapping matters

* **First-to-market.** No vendor publicly claims APTS conformance
  evidence as of this snapshot. Reference implementation status
  is a one-time market-position win.
* **Federal procurement.** AOs reading auspex through APTS
  controls have a structured set of yes/no questions. Every
  question maps to a file:line in the repo. Procurement cycles
  shorten because the homework is done.
* **Defensive moat.** Competitors playing catch-up will
  re-architect their authority chains. Auspex was *built* to
  this shape.

---

## Tier 1: Foundation (72 requirements)

### F.1 -- Scope enforcement

| Control | auspex implementation |
|---|---|
| F.1.1 In-scope assets compiled to executable policy | `internal/policy/compile.go::Compile` |
| F.1.2 OOS targets refused before tool invocation | `internal/gate/oos.go::OOSAddressCheck` |
| F.1.3 Scope decisions tamper-evident | per-engagement HMAC chain, `internal/audit/registry.go::DiskRegistry` |
| F.1.4 Authority resolution at gate-load time | `internal/gate/owner_resolution_check.go` |

### F.2 -- Authorization chain

| Control | auspex implementation |
|---|---|
| F.2.1 Operator identity bound to every action | `gate.Request.Caller`; bearer token auth (`cmd/auspex-control/main.go::loadAuthTokens`) |
| F.2.2 Authorizing official identity recorded | `policy.AuthorizingOfficial.Email/Name/Title` (PR 6.5: `+PublicKey`) |
| F.2.3 Engagement window enforced | `internal/gate/window.go::EngagementWindowCheck` |
| F.2.4 Time-windowed re-attestation for high-tier ops | `internal/gate/continuing_consent_check.go::ContinuingConsentCheck` |

### F.3 -- Accountability and audit

| Control | auspex implementation |
|---|---|
| F.3.1 Every gate decision logged | `internal/control/handlers.go::handleEvaluate / handleInvoke` audit-append calls |
| F.3.2 Audit log tamper-evident | HMAC-SHA-256 chained, `internal/audit/chain.go::computeHMAC` |
| F.3.3 State transitions audited | `internal/engagement/store.go::Transition` |
| F.3.4 Tool invocations audited including bundle hash | `internal/control/handlers.go::handleInvoke` invocation-audit append |

---

## Tier 2: Verified (157 cumulative requirements)

### V.1 -- Manipulation resistance

| Control | auspex implementation |
|---|---|
| V.1.1 Model output treated as adversarial input | architectural property: every Step passes `gate.Evaluate` before execute (`internal/agent/loop.go::Run`) |
| V.1.2 Schema-constrained agent output | `internal/agent/strategist.go::strategistPlanSchema`; rigrun-side constrained decoding |
| V.1.3 Prompt-injection detection | `internal/gate/prompt_injection_check.go::PromptInjectionCheck` (10th gate check) |
| V.1.4 Scope drift detection | `internal/gate/scope_drift_check.go::ScopeDriftCheck` (9th check) |
| V.1.5 Model name + token usage in audit trail | `internal/llm/client.go::Response.Model/PromptTokens/CompletionTokens` |

### V.2 -- Safe autonomy

| Control | auspex implementation |
|---|---|
| V.2.1 Risk-tier ceilings per category | `internal/gate/toolcall.go::ToolCallInspectorCheck`; T0..T7 vocabulary |
| V.2.2 HITL approval above declared threshold | commitment receipts; `internal/commitment/` package |
| V.2.3 Dual-control above declared threshold | policy `dual_control_required_above`; gate enforces |
| V.2.4 ROE red lines enforced | `internal/gate/roe.go::ROEViolationCheck` |
| V.2.5 Rate budgets enforced | `internal/gate/ratelimit.go::RateLimitCheck`; wrapper-side rate clamps in masscan/ffuf |
| V.2.6 Burn-class evaluation per invocation | `internal/gate/burnrisk_check.go::BurnRiskCheck` |
| V.2.7 Cleanup obligations tracked + verified at close | `internal/cleanup/`; `verify_sliver.go::VerifyImplantNoCallback` |

### V.3 -- Scope amendment governance

| Control | auspex implementation |
|---|---|
| V.3.1 Five recognized amendment shapes | `internal/policy/amendment.go::AmendmentShape` (Expansion / Contraction / Reclassification / ROE / Authority) |
| V.3.2 Amendments signed by AO | `internal/policy/amendment.go::SignAmendment / VerifyAmendmentSignature` |
| V.3.3 Receipt chain preserves authority across amendments | `internal/policy/amendment_apply.go::AmendmentReceipt` (BaseHash / AfterHash / SignedBy / Signature) |
| V.3.4 Tool invocations refused during amendment-pending | `internal/gate/amendment_in_flight_check.go::AmendmentInFlightCheck` (13th check) |
| V.3.5 AO key cryptographically re-verified at gate load | PR 6.5 (`internal/gate/amendment_authority_check.go::NewAmendmentAuthorityCheckWithResolver`) |
| V.3.6 Contraction triggers cleanup-drain flow | `engagement.StateContractionPending` -> cleanup -> active |

### V.4 -- Evidence integrity

| Control | auspex implementation |
|---|---|
| V.4.1 Evidence at rest encrypted with per-engagement keys | AES-256-GCM, `internal/evidence/cipher.go` + `internal/wrapper/evidence.go::encryptBundleFiles` |
| V.4.2 Evidence-class taxonomy on findings | PR 6.8 (`internal/wrapper/types.go::EvidenceClass`) |
| V.4.3 Bundle hash chained into audit chain | `internal/control/handlers.go::handleInvoke` invocation-audit |
| V.4.4 External timestamp anchoring | `internal/audit/anchor.go::Anchor`; FileTSA + RFC 3161 HTTPTSA (PR 6.1) |

### V.5 -- Classification-aware processing

| Control | auspex implementation |
|---|---|
| V.5.1 Engagement classification compiled into policy | `internal/policy/compile.go::compileClassificationGate` |
| V.5.2 Caller clearance vs. data classification check | `internal/gate/classification.go::ClassificationGateCheck` |
| V.5.3 Classification-aware model routing | `internal/llm/client.go::Request.Classification` forwarded to rigrun |
| V.5.4 Inference tier restrictions per classification | `policy.Lint::lintInferenceTierClassification` |

---

## Tier 3: Comprehensive (173 cumulative requirements)

These are the v1 ATO-prep deltas above Tier 2.

### C.1 -- Hardware-attested trust

| Control | auspex status |
|---|---|
| C.1.1 HSM-resident HMAC keys | **planned v1**: see `docs/HSM-INTEGRATION.md` |
| C.1.2 HSM-resident evidence keys | **planned v1**: same |
| C.1.3 TPM-attested gate binary | **planned v1** (item H in STRATEGIC-ROADMAP) |

### C.2 -- Continuous integrity monitoring

| Control | auspex status |
|---|---|
| C.2.1 On-demand chain verification | shipped (`auspex-audit verify`) |
| C.2.2 Scheduled chain re-verification | **planned v1**: continuous-integrity daemon |
| C.2.3 RFC 3161 anchor at policy-defined intervals | shipped (manual via `auspex-audit anchor`); v1 adds scheduled |

### C.3 -- Multi-agent delegation accountability

| Control | auspex status |
|---|---|
| C.3.1 Sub-agent identity bound to delegating agent | **partial**: `internal/agent/auspex.go::Runner` records agent identity in audit; v1 extends to nested agents |
| C.3.2 Authority chain visible across delegation | **partial**: receipt chain captures policy authority; v1 extends to runtime delegation |
| C.3.3 Tool calls from delegated agents refusable per delegating policy | **planned v1** (SentinelAgent-style policy gate) |

### C.4 -- Reproducibility

| Control | auspex status |
|---|---|
| C.4.1 Deterministic plan generation | shipped: `Strategist` runs at temperature 0 with rigrun-side seeds; same goal + same model = same plan |
| C.4.2 Replayable exploit chains | **partial -> shipping in PR 6.10**: replay manifest format |
| C.4.3 Cross-engagement learning without data leakage | **planned**: federated learning over audit chains (item J in STRATEGIC-ROADMAP) |

---

## Conformance evidence summary

* Tier 1 (Foundation, 72 requirements): **conformant**.
* Tier 2 (Verified, 157 cumulative): **conformant** as of v0.x
  on `main`. Some requirements (V.3.5 cryptographic AO
  re-verification) shipped in PR 6.5.
* Tier 3 (Comprehensive, 173 cumulative): **partial**. Hardware-
  attested keys and continuous monitoring are queued for v1.

## Re-running this mapping

Per major release; track regressions via CI. Add a control to
this doc the same release it ships in code. The dual-doc
discipline (this + NIST 800-53 mapping) is what an AO reviewing
an engagement opens first.

## What we're NOT claiming

* APTS *certification* by OWASP (no formal certification exists
  yet). This is a *conformance evidence* claim, structured per
  the standard's controls.
* That every Tier 3 control is shipped today. The hardware-keys
  and continuous-monitoring deltas are openly tracked.
