# NIST 800-53 control mapping

Maps auspex v0.x implementation to NIST SP 800-53 Rev. 5 control
families. Scope: the four families an AO will read first (AC, AU,
SC, SI). Family-by-family deep dives with file:line citations.

This is the `auspex/main` snapshot at end of Phase 1. Re-run
mapping per major release; track gaps in the residual-risk
sections.

The auspex deployment context this mapping assumes: a single
control-plane instance running per-engagement, federally-fit
configuration (`--audit-root` / `--audit-key-dir` /
`--evidence-key-dir` set; rigrun routing classification-aware to
mycelium-local for SECRET+).

---

## AC -- Access Control

### AC-2 (Account Management)

* **Operator identities** -- bearer-token to user-id mapping at
  `cmd/auspex-control/main.go::loadAuthTokens`. Tokens loaded
  from a file at startup; token rotation is operator workflow.
* **Approver identities** -- per-approver Ed25519 public keys
  loaded at startup from `--approver-keys <dir>` per
  `cmd/auspex-control/main.go::loadApproverKeys`.
* **Authorizing Official identity** -- baked into the engagement
  policy via `Authorization.AuthorizingOfficial`
  (`internal/policy/types.go::AuthorizingOfficial`); refreshed
  via Authority-shape amendment (`internal/policy/amendment.go::AmendmentAuthority`).

**Residual risk:** v0.x has no per-tenant isolation; multi-tenant
account management lands in v1.

### AC-3 (Access Enforcement)

* **Engagement state machine** is the access-enforcement
  mechanism for tool invocations:
  `internal/engagement/types.go::legalTransitions` defines the
  state graph; tools only fire from `active` or
  `amendment_pending` states (`internal/control/handlers.go::handleInvoke`).
* **Gate's ToolCallInspectorCheck** enforces per-category risk-tier
  ceilings: `internal/gate/toolcall.go`. Categories above
  declared maximum refuse; HITL/dual-control thresholds
  configured per engagement.

### AC-6 (Least Privilege)

* **Per-engagement scope** is law: `OOSAddressCheck`
  (`internal/gate/oos.go`), `OwnerResolutionCheck`
  (`internal/gate/owner_resolution_check.go`).
* **Wrapper allowlists** restrict CLI flags that can reach
  external binaries:
  `internal/wrapper/nmap.go::allowedNmapArgs`,
  `internal/wrapper/masscan.go::allowedMasscanArgs`,
  `internal/wrapper/nuclei.go::allowedNucleiArgs`,
  `internal/wrapper/sliver.go::allowedSliverArgs`, etc. Anything
  outside the allowlist returns a typed error before subprocess
  invocation.

### AC-12 (Session Termination)

* **Engagement close** refuses while ProducedArtifacts remain
  pending: `internal/engagement/store.go::Transition` (the
  cleanup-gate path). Sliver implants specifically:
  `internal/cleanup/verify_sliver.go::VerifyImplantNoCallback`.
* **Continuing consent rolling window**:
  `internal/gate/continuing_consent_check.go::ContinuingConsentCheck`
  -- T4+ tool calls require an operator commitment receipt
  within the policy's `RevalidateEverySeconds` window. If the
  operator goes home, agent authority lapses inside the next
  window.

---

## AU -- Audit and Accountability

### AU-2 (Event Logging)

Every consequential decision lands in the per-engagement audit
chain. Logged events:

* Gate decisions (`internal/control/handlers.go::handleEvaluate`,
  `handleInvoke`, `handleUIInvokePost`).
* State transitions (`internal/engagement/store.go::Transition`).
* Tool invocations including bundle hash + finding count (same
  handlers).
* Amendment proposals and applies (
  `internal/control/amendment_handlers.go`).

### AU-3 (Content of Audit Records)

`internal/audit/types.go::Entry` defines the entry shape:

```
SchemaVersion uint
Sequence      uint64
PrevHMAC      string  (hex)
ThisHMAC      string  (hex)
Timestamp     time.Time
EngagementID  string
Kind          Kind
Stage         Stage
Check         string
Outcome       Outcome
Classification string
PolicyVersionAtEval string
AmendmentID   string
Detail        map[string]any
```

Required fields: `Kind`, `EngagementID`, `Timestamp`,
`Sequence`, `PrevHMAC`, `ThisHMAC`. The `Detail` map carries
event-class-specific structured context (target, tool,
caller, reason, etc.).

### AU-7 (Audit Reduction and Report Generation)

* `auspex-audit head` / `auspex-audit tail` for windowed views.
* `auspex-audit verify` for full-chain integrity proof.
* `auspex-report` produces federal-grade Markdown / HTML
  deliverables with engagement state timeline, gate activity,
  invocations, findings, and (if Mercury-narrated) executive
  summary, methodology, findings commentary, and
  recommendations.

### AU-9 (Protection of Audit Information)

* **HMAC chaining**: `internal/audit/chain.go::computeHMAC`.
  Tampering with any field except `ThisHMAC` itself breaks the
  HMAC; tampering with `ThisHMAC` is detected by comparison
  against recomputed value (`internal/audit/chain.go::verifyReader`).
* **Per-engagement keys**: `internal/audit/registry.go::DiskRegistry`
  generates a 32-byte key per engagement at first For() call;
  compromise of one chain's key cannot forge entries in another.
* **External anchoring**:
  `internal/audit/anchor.go::Writer.Anchor` writes a TSA-signed
  timestamp entry. v0.x ships FileTSA (deterministic local
  Ed25519); v1 ships RFC 3161 HTTP TSA client.

### AU-10 (Non-Repudiation)

* Operator signs compiled signet policy with Ed25519
  (`internal/policy/sign.go::Sign`,
  `internal/policy/sign.go::Verify`).
* Authorizing Official signs amendments
  (`internal/policy/amendment.go::SignAmendment`,
  `VerifyAmendmentSignature`).
* Receipt chain on amended policies preserves the AO's
  signature for each scope change
  (`internal/policy/amendment_apply.go::AmendmentReceipt`).

### AU-12 (Audit Record Generation)

* Audit chain Append is fsync'd (`internal/audit/chain.go::appendJSONL`).
* Audit chain is append-only: writers cannot edit prior
  entries. Tampering is structurally detectable.

---

## SC -- System and Communications Protection

### SC-7 (Boundary Protection)

* Wrapper allowlists are the boundary-protection mechanism
  for what auspex can do to the customer network. Each
  wrapper's `SideEffectsDeclared()` lists the categories of
  customer-side log entries it produces, audited per
  invocation.
* **In-scope / out-of-scope**:
  `internal/gate/oos.go::OOSAddressCheck` -- IP/CIDR/domain
  containment with explicit OOS subnets and rule-tagged
  refusals. `OwnerResolutionCheck` enforces the engagement's
  authorizing-authority domain envelope.

### SC-8 (Transmission Confidentiality and Integrity)

* TLS-terminated control plane (`cmd/auspex-control/main.go::ListenAndServeTLS`)
  via `--tls-cert` / `--tls-key` flags. Plaintext serving via
  `--listen` is dev/test only.
* `auspex-agent` -> `rigrun` over HTTPS bearer auth
  (`internal/llm/client.go::HTTPClient`).

### SC-12 (Cryptographic Key Establishment / Management)

* **Operator key**: Ed25519, generated by
  `auspex-policyc keygen` (PKIX PEM).
* **AO key**: Ed25519, same generation path.
* **Audit HMAC keys**: 32-byte random per engagement, generated
  by `audit.DiskRegistry::loadOrCreateKey`.
* **Evidence keys**: 32-byte AES-256 random per engagement,
  generated by `evidence.DiskKeyRegistry::Generate`.
* **TSA keys** (FileTSA): Ed25519, generated by
  `audit.GenerateFileTSAKey`.

**Residual risk:** All keys are on-disk (0600). HSM/KMS-backed
implementations (`HSMKeyRegistry`) queued for v1.

### SC-13 (Cryptographic Protection)

* **Symmetric**: AES-256-GCM for evidence at rest
  (`internal/evidence/cipher.go`). NIST SP 800-38D conformant.
* **Asymmetric**: Ed25519 for policy + amendment signing
  (`internal/policy/sign.go`). NIST FIPS 186-5 conformant.
* **MAC**: HMAC-SHA-256 for audit chain
  (`internal/audit/chain.go`). NIST FIPS 198-1 conformant.
* **Hash**: SHA-256 throughout. NIST FIPS 180-4 conformant.

### SC-23 (Session Authenticity)

* Operator commitment receipts (`internal/commitment/`) bind
  each high-tier action to a fresh Ed25519 signature within a
  rolling time window. Stale receipts are refused
  (`internal/gate/continuing_consent_check.go`).

### SC-28 (Protection of Information at Rest)

* **Evidence bundles**: AES-256-GCM per engagement,
  `internal/wrapper/evidence.go::encryptBundleFiles`. Manifest
  carries `enc_algo`, per-file nonce, plain-hash, ciphertext-hash.
* **Audit chains**: HMAC-protected (integrity) but not
  encrypted (the chain content is intentionally legible to a
  verifier; only the engagement_id field requires looking up
  the chain). v1 may optionally encrypt chain payload while
  preserving HMAC over the ciphertext.

---

## SI -- System and Information Integrity

### SI-3 (Malicious Code Protection)

* **Wrapper allowlists** prevent operator-supplied flags from
  triggering malicious-mode operation in external binaries
  (e.g., nmap `--script`, sliver `--debug`, nuclei `-code`).
* **Implant deployment is operator-driven, not auspex-
  automated** -- documented design constraint in
  `internal/wrapper/sliver.go`. Auspex generates implant
  binaries; the operator deploys with their own tradecraft.
  This prevents the "did the AI choose deployment?" audit
  question.

### SI-4 (System Monitoring)

* Real-time event stream via SSE
  (`internal/control/agent_run_handlers.go::runEngagementSSE`)
  for the operator UI's agent-run page.
* Audit chain is the post-engagement detection surface;
  `auspex-audit verify` runs on demand.

**Residual risk:** No automated continuous monitoring of the
audit chain in v0.x. v1 ships a daemon that
re-verifies chains and alerts on integrity break.

### SI-7 (Software, Firmware, and Information Integrity)

* **Policy integrity**: Ed25519 signature over canonical YAML
  form. `internal/policy/sign.go::Verify` runs at
  `gate.Open()` time.
* **Receipt chain**: every amendment links to the prior
  policy's `AfterHash` (`internal/policy/amendment_apply.go::AmendmentReceipt.BaseHash`),
  forming a verifiable chain rooted at the genesis policy hash.
* **Evidence bundle integrity**: per-file SHA-256 in the
  manifest; manifest itself signed via the audit chain entry
  that references the bundle hash.

### SI-10 (Information Input Validation)

* **Engagement ID**: `audit.validateEngagementID` (and the
  identical helper in `evidence.validateEngagementID`)
  rejects unsafe characters at path-construction edges.
* **Wrapper params**: each wrapper's `Validate` method runs
  before `Execute`. Allowlists constrain the input domain.
* **Amendment shapes**: `policy.ValidateAmendment` requires
  exactly one of the five shape diffs to be populated and the
  `Shape` field to match.

### SI-11 (Error Handling)

* Gate errors are typed (refuse / escalate / allow) with
  reason codes; auditing surfaces the typed reason
  (`internal/gate/types.go::Result`).
* Wrapper errors fall into one of: build-time (binary not on
  PATH), validate-time (unsafe params), execute-time (subprocess
  fail). Each surfaces to a typed error to the caller.

---

## Out-of-scope families (not yet mapped)

The following families are tracked for v1 mapping work
(post-Phase 1):

* **CM** (Configuration Management) -- partially covered via
  signed policies + receipt chain; needs explicit baseline +
  drift detection.
* **CP** (Contingency Planning) -- backup/restore for audit
  chains; not implemented in v0.x.
* **IR** (Incident Response) -- v0.x has cleanup-gate machinery
  for engagement-close; v1 needs explicit IR-runbook artifacts
  (already drafted at `docs/incident-runbooks.md`, not yet
  exercised).
* **PE** (Physical and Environmental Protection) -- deployment
  context-specific; HSM key custody (when v1 lands) interacts
  with PE controls.

## Versioning

Re-run this mapping per major release. Track deltas alongside
THREAT-MODEL refresh in the same PR. v0.x snapshot covers the
PR-1.1-through-5.4 state of `main`.
