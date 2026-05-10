# auspex threat model

Snapshot dated against the v0.x state on `main` (post-PR 5.2,
end of Week 5 polish). Companion to
[`docs/13-RISK-REGISTER.md`](13-RISK-REGISTER.md), which is
business-risk-shaped; this doc is security-properties-shaped.
Read both together before designing anything that touches gate,
audit, evidence, or amendments.

## Trust boundaries

```
+---------------------------------------------------------+
|  Customer network (untrusted; the engagement target)    |
+---------------------------------------------------------+
              ^                          ^
              | wrapper invocations      |
              | (allow-listed args only) |
+---------------------------------------------------------+
|  Wrapper sandbox (per-engagement; in-process for now,   |
|  per-engagement container in v1)                        |
+---------------------------------------------------------+
              ^
              | gate.Evaluate (deterministic)
+---------------------------------------------------------+
|  Gate (signed policy; 13 standard checks; no LLM input) |
+---------------------------------------------------------+
              ^
              | proposes Step (from LLM output)
+---------------------------------------------------------+
|  Agent layer (Strategist + Runner + Mercury)            |
|  Treats LLM output as ADVERSARIAL INPUT                 |
+---------------------------------------------------------+
              ^
              | rigrun (classification-aware routing)
+---------------------------------------------------------+
|  LLM (cloud-tier or mycelium-local; out of trust scope  |
|  for authority decisions; included in audit trail)      |
+---------------------------------------------------------+

+---------------------------------------------------------+
|  Audit chain (per-engagement HMAC; tamper-evident)      |
|  Evidence (per-engagement AES-GCM; encrypted at rest)   |
|  Receipt chain (Authorizing Official signatures)        |
+---------------------------------------------------------+
```

## Assets

| Asset | Why it matters | Sensitivity |
|---|---|---|
| Engagement signed policy (`*.signet.yaml`) | Defines authorized scope | High |
| Audit chain (per-engagement JSONL + HMAC key) | Tamper-evident record of every consequential decision | Critical |
| Evidence bundles (per-invocation, AES-GCM at rest) | Customer-derived data; may include PII | Critical |
| Authorizing Official Ed25519 keypair | Authority for amendments | Critical |
| Operator Ed25519 keypair | Signs compiled policies + amendments after AO sign-off | High |
| Per-engagement HMAC keys | Authenticates individual chains | Critical |
| Per-engagement evidence keys (AES-256) | Decrypts bundle ciphertext | Critical |
| Sliver C2 implant binaries | T4 artifacts; require cleanup | Critical |
| Operator commitment receipts | Demonstrates HITL presence at high tier | High |
| rigrun bearer tokens | LLM access | Medium |

## Adversaries (in priority order)

### A1: Compromised LLM (Strongest threat — primary design driver)

The LLM is treated as adversarial input. Threats:

* Returns a malicious tool/target/argument hoping the gate will
  pass it.
* Returns prompt-injection payloads attempting to escape the
  schema and emit free-form text the orchestrator might
  interpret as commands.
* Returns plausible-but-wrong narrative to mislead an AO
  reading the report.

**Mitigations (current):**

* Every Step passes through `gate.Evaluate` before execution.
  No code path lets an agent action reach a wrapper without a
  deterministic policy check (see
  `internal/agent/loop.go::Run` and
  `internal/agent/auspex.go::Runner.Run`).
* Strategist output is JSON-schema-constrained at the rigrun
  layer; non-conforming output produces empty plan -> escalate.
* `PromptInjectionCheck` (10th gate check) screens free-form
  fields for known injection markers.
* `ScopeDriftCheck` flags external-asset references and
  classification-marker drift in agent output.
* Mercury narrative is a separate role from Strategist; it
  CANNOT propose actions. Documented in `internal/agent/mercury.go`.
* All gate decisions audited with model name + token usage so
  an investigator can later question any decision the LLM
  influenced.

**Residual risk:** A model that consistently emits subtly-bad
proposals across many runs may train the operator to
auto-approve. v1 mitigation: anomaly detection on plan-level
patterns, surfaced to the operator UI.

### A2: Compromised operator station

Threats:

* Operator's machine is compromised; attacker submits scope
  amendments or executes wrappers with operator's signing key.
* Stolen operator commitment-receipt key forges HITL approval.

**Mitigations (current):**

* Operator key signs the compiled policy at engagement create
  time only; per-action authority comes from commitment
  receipts (separate key in v1; same key in v0.x).
* Commitment receipts are time-windowed
  (`ContinuingConsentCheck` rolling-window); a stolen key
  cannot retroactively sign actions older than the window.
* `OOSAddressCheck` + `EngagementWindowCheck` constrain what
  the gate accepts even from a compromised operator: the
  signed policy is the boundary.

**Residual risk:** A compromised operator can still launch
in-scope actions. v1 mitigation: dual-control above T5 (already
declarable in policy; operator workflow ramp-up is the gap).

### A3: Compromised Authorizing Official station

Threats:

* AO's signing key is stolen; attacker proposes scope-expansion
  amendments to in-scope a target the customer never authorized.

**Mitigations (current):**

* `AmendmentAuthorityCheck` (12th gate check, structural in
  v0.x) rejects amendments whose `SignedBy` doesn't match the
  engagement's on-file AO identity.
* Amendments produce receipt-chained policy hashes; a forged
  amendment shows up in the audit trail with a permanent record.
* `AmendmentInFlightCheck` (13th check) refuses tool
  invocations during `amendment_pending`, so a forged
  contraction-shape amendment cannot proceed faster than the
  cleanup-drain workflow.

**Residual risk:** v0.x AmendmentAuthorityCheck is structural
(matches `SignedBy`); cryptographic re-verification of the AO
signature against the canonical amendment bytes lands in v1
(see `docs/PHASE-1-EXECUTION.md` Beyond-Week-5 queue).

### A4: Insider with audit-write access

Threats:

* Operator (or compromised auspex host) tampers with audit
  chain to hide an OOS action.

**Mitigations (current):**

* Per-engagement HMAC chains: tampering breaks the chain at
  the offending entry AND every subsequent entry. Detectable
  via `auspex-audit verify`.
* RFC 3161-style anchor (PR 2.6 ships FileTSA stub; HTTP TSA
  in v1): periodic external timestamp commitments mean an
  attacker who later compromises the HMAC key still cannot
  forge a chain whose head was anchored by a trusted TSA.
* Per-engagement chains: a compromise of one engagement's HMAC
  key cannot forge entries against any other engagement.

**Residual risk:** Real-time tampering before the next anchor
fires is undetectable from the chain itself. v1: anchor every
N entries (currently manual via `auspex-audit anchor`). A
detection-rate vs. cost trade-off for ATO design.

### A5: Customer-target attacker (active during engagement)

Threats:

* Target's defenders identify auspex traffic and feed false
  responses to manipulate the gate / agents.
* Target's logs are compromised mid-engagement to hide our
  activity (we're testing them, but their attacker may also be
  active).

**Mitigations (current):**

* All wrapper output is captured to per-engagement evidence
  bundles (encrypted at rest, integrity-verified by manifest
  hash).
* Wrappers declare `BurnClass` so the operator knows when a
  scan is loud enough that target-side observation would
  notice.
* `BurnRiskCheck` (7th check) refuses or escalates wrappers
  whose burn class exceeds the engagement's tolerance.

**Residual risk:** Rate-limited adaptive attackers crafting
responses to specific wrapper behaviors are out of scope for
v0.x. Realistic for v1+ with EDR-class engagements.

### A6: Supply-chain compromise

Threats:

* Compromised wrapper binary (nmap, masscan, sliver) ships
  malicious behavior.
* Compromised Go module dependency (we currently pull yaml.v3,
  cobra, modernc.org/sqlite) ships a backdoor.

**Mitigations (current):**

* Wrapper allowlist: only specific flags are passable to
  external binaries. A compromised binary's malicious flags
  are still excluded.
* Pure-Go SQLite (no cgo) reduces native-library attack
  surface.
* Build reproducibility: `-trimpath -ldflags "-s -w"` in CI
  release builds; SHA-256 manifest published per release.

**Residual risk:** A subverted external binary's CORE behavior
(not its flags) is still trusted. v1: per-wrapper sandboxing
(seccomp / OS containers) and binary attestation
(cosign/sigstore).

## Detection / response

* Audit chain integrity: `auspex-audit verify` on demand;
  nightly job in v1.
* Anomaly detection: not implemented in v0.x. Manual review
  of state timeline + gate refusal rates.
* IR: an engagement whose state is in `cleanup` cannot close
  until ProducedArtifacts verify clean — built-in guard for
  the "did we delete the implant" question.

## Out of scope (v0.x)

The following are known gaps; tracked for v1+:

* **Multi-tenant control plane** -- v0.x is single-operator.
  Per-tenant isolation, RBAC, per-tenant audit roots all
  v1 work.
* **HSM / KMS-backed keys** -- v0.x uses on-disk keys (0600).
  HSM-backed `audit.Registry` and `evidence.KeyRegistry`
  implementations are queued in the
  Beyond-Week-5 list.
* **Real RFC 3161 HTTP TSA client** -- v0.x stubs HTTPTSA
  with `ErrHTTPTSANotImplemented`. FileTSA is sufficient for
  dev and CI; production needs a real TSA in v1.
* **Container-sandboxed wrappers** -- v0.x runs wrappers
  in-process. v1 ships per-engagement seccomp profiles or
  OS-container isolation.
* **Real-time tamper detection** -- v0.x detects tampering at
  next `auspex-audit verify`. v1 ships continuous chain-
  integrity monitoring with alerting.

## Threat-model versioning

This doc is regenerated on every Phase boundary. v0.x is
end-of-Phase-1; expect a refresh with v1 architecture changes
(multi-tenancy, HSM-backed keys, container sandboxing, real
TSA). When you ship a change that materially affects a
trust-boundary or asset, update the relevant section in the
same PR.
