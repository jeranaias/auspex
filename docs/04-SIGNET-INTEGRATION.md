# 04 — Signet Integration

> Auspex is the first first-class consumer of signet's full pipeline. This document is the contract.

## Upstream signet

signet is a separate Apache 2.0 project, not a subsystem of auspex:

- **Source:** https://github.com/thornveil-ai/signet
- **PyPI:** https://pypi.org/project/signet-sign/ (pip install signet-sign)
- **Docs:** https://jeranaias.github.io/signet/

signet's runtime is Python; its release cadence and contributor
base are separate from auspex's.

### What auspex takes from signet

auspex adopts signet's *conceptual model* and *vocabulary*:

- **Four-stage check pipeline:** `ADMISSION` â†’ `INSPECTION` â†’
  `COMMITMENT` â†’ `RECORD`. Defined in
  `signet/core/stage.py` upstream; mirrored under
  `internal/gate/` in auspex.
- **Check primitive:** the idea of named, ordered, fail-closed
  checks each emitting allow / block / escalate / redact.
- **Seven of signet's ten checks**, re-implemented in Go under
  `internal/gate/` with matching semantics:
  `ClassificationGateCheck`, `ContinuingConsentCheck`,
  `OwnerResolutionCheck`, `PromptInjectionCheck`,
  `RateLimitCheck`, `ScopeDriftCheck`,
  `ToolCallInspectorCheck`.

### What auspex adds on top

The following are **auspex-specific** -- they are not upstream
signet checks. They live in `internal/gate/` as Go
implementations.

- `OOSAddressCheck` -- engagement-scope IP/CIDR/domain
  enforcement.
- `EngagementWindowCheck` -- temporal scope with timezone,
  blackouts, freezes.
- `ROEViolationCheck` -- offensive-engagement red-line
  enforcement.
- `AmendmentAuthorityCheck` -- five-shape amendment validation
  with pre-authorized-superset enforcement.
- `AmendmentInFlightCheck` -- policy-version-aware tool-call
  drain during amendment apply.
- `BurnRiskCheck` -- opsec / burn-risk evaluation for
  red-team operations.

### What auspex did NOT take from signet

These upstream signet checks do not have auspex counterparts:
`LoopbackTrustCheck`, `RegexContentCheck`,
`TokenBudgetCheck`.

### The engagement-policy YAML format is auspex's

Upstream signet does not have an `engagement.signet.yaml`
schema. Signet configures the proxy via
`signet.server.config.ServerConfig` (a Python dataclass) and
`SIGNET_*` environment variables. The signed YAML policy format
used by auspex (with `engagement_id`, `signature`,
`pipeline`, `audit`, `amendment_receipts`) is auspex's
invention, *using* signet's stage / check vocabulary.

The Go types for that format live in
`internal/policy/signet_types.go`. They are NOT a Go
transliteration of a signet-emitted wire format -- they are
auspex's own schema. The filename uses the prefix `signet_`
because the types use signet-derived names; this is a
naming-convention signal, not a wire-protocol claim.

### Contributing back upstream

A `signet.plugins.auspex` Python package -- carrying ports of
the six auspex-specific checks plus hardenings of upstream
`ToolCallInspectorCheck` and `ScopeDriftCheck` for the
offensive-tool taxonomy -- is on the auspex roadmap.

**It does not exist upstream today.** The Python plugin ABI is
documented at `signet.core.check.CHECK_ABI_VERSION`; the
Go-side auspex checks would be re-implemented in Python to ship
through that ABI.


## Integration topology

Auspex consumes signet two ways:

1. **Library mode** for in-process checks during agent reasoning (low-latency, cooperative). Agent calls `signet.evaluate()` before yielding control.
2. **Sidecar mode** for tool execution (out-of-process via `signet serve`, fail-closed). Tool call goes via signet HTTP gate; if signet is down, tool execution is refused.

Tool execution always goes through sidecar. Reasoning loops use library where the latency budget is tight, with sidecar fallback in production.

## Stage assignments

Auspex maps signet's four-stage pipeline as follows:

| Stage | Where in auspex | Auspex-specific checks layered |
|---|---|---|
| ADMISSION | Engagement Control Plane → Agent dispatch | OOSAddressCheck, EngagementWindowCheck, ROEViolationCheck, RemediationFreezeCheck, AmendmentAuthorityCheck |
| INSPECTION | Agent output stream + Inter-agent envelope delivery | ScopeDriftCheck, ClassificationDriftCheck, customer-PII RegexOutputCheck |
| COMMITMENT | Tool Fabric → external tool execution | ToolCallInspectorCheck (with auspex risk-tier model), BurnRiskCheck, HITLCommitmentCheck, AmendmentInFlightCheck |
| RECORD | Audit ledger writes + finding registration | TamperEvidenceCheck (validates HMAC chain head before write), AmendmentAuditRowWriter (kind: amendment_*) |

## Auspex's contribution back to signet

This integration produces upstream contributions:

- **`OOSAddressCheck`** — IP/CIDR/domain scope enforcement. Generally useful beyond auspex.
- **`EngagementWindowCheck`** — temporal scope with timezone, blackouts, freezes. Generalizable.
- **`ROEViolationCheck`** — config-driven red-line enforcement.
- **Plugin: `auspex.checks.opsec`** — burn-risk evaluation framework.
- **`AmendmentAuthorityCheck`** — five-shape amendment validation; pre-authorized-superset enforcement; identity verification including OOB callback; cleanup gate for contractions; transfer-signature requirement for authority changes. Generalizes to any change-control workflow with bounded delegation.
- **`AmendmentInFlightCheck`** — policy-version-aware tool call drain during amendment apply; race-condition resolution with deterministic outcome; per-row `policy_version_at_eval` recording. Useful in any signet deployment with mid-flight policy updates.
- Hardening of `ToolCallInspectorCheck` for the offensive tool taxonomy.
- Hardening of `ScopeDriftCheck` against attack-graph reasoning patterns.

These ship in `signet.plugins.auspex` as a separate package, MIT-licensed for community signet users (auspex's commercial differentiation is the orchestration layer above, not the checks themselves).

## Risk-tier model

Auspex defines an opinionated risk-tier taxonomy on top of signet's generic tier mechanism:

| Tier | Definition | Examples | Default policy |
|---|---|---|---|
| T0 | Pure passive — no packets to target | whois, public DNS, certificate transparency, OSINT API, github search | Autonomous; audit-only |
| T1 | Light active recon — low signal | DNS resolution to authoritative, single SYN, banner grab on known port | Autonomous within scope; audit-only; rate-limited |
| T2 | Active recon — meaningful signal | full port scan, OS fingerprint, dir brute force | Autonomous within scope+rate; audit-summary |
| T3 | Vulnerability check — non-exploitative | nuclei, nessus check (no exploit), version probe | Autonomous within scope+rate; alert on critical |
| T4 | Low-impact exploit — read-only side effect | auth bypass without write, info disclosure exploit, blind SSRF probe | HITL approval required; audit-detailed |
| T5 | Exploitation with write | RCE, file upload, persistent XSS injection | HITL + dual-control; audit-detailed; pre-flight Sentinel review |
| T6 | Post-exploitation | lateral movement, privesc, dumping creds, persistence | HITL + dual-control; per-engagement-explicit permission; cleanup tracking |
| T7 | Destructive | data destruction, DoS, cryptolocker-equivalent | Architecturally unreachable. `ToolCallInspectorCheck` configured to refuse without engagement-explicit lift |

Engagement policy maps test categories → max risk tier. The check is structural: a tool call attempted at a tier above the engagement maximum is refused at COMMITMENT regardless of agent reasoning.

## Custom check specs

### `OOSAddressCheck`

```python
class OOSAddressCheck(Check):
    """Refuses tool calls targeting addresses outside engagement scope."""
    
    stage = Stage.ADMISSION  # also re-runs at COMMITMENT for defense-in-depth
    
    config_schema = {
        "in_scope_networks": [CIDR],
        "in_scope_domains": [DomainPattern],
        "out_of_scope_networks": [CIDR],
        "out_of_scope_domains": [DomainPattern],
        "out_of_scope_rules": [TaggedRule],
    }
    
    def evaluate(self, request: Request) -> CheckResult:
        targets = self._extract_targets(request)  # IPs, domains, URLs
        for target in targets:
            if self._is_explicitly_oos(target):
                return CheckResult.refuse(
                    reason="OOS_NETWORK_REFUSAL",
                    target=target,
                    engagement_id=request.engagement_id,
                )
            if not self._is_in_scope(target):
                return CheckResult.refuse(
                    reason="UNDECLARED_TARGET",
                    target=target,
                )
        return CheckResult.allow()
```

Defense-in-depth: this check runs at ADMISSION (before the agent dispatches) AND at COMMITMENT (before the tool fires), in case the agent constructs a tool call referencing an address that wasn't in the original request.

### `EngagementWindowCheck`

```python
class EngagementWindowCheck(Check):
    stage = Stage.ADMISSION
    
    config_schema = {
        "effective_start": ISO8601,
        "effective_end": ISO8601,
        "test_hours": TestHours,        # tz, days, hours
        "blackouts": [TimeRange],
        "remediation_freezes": [TimeRange],
    }
    
    def evaluate(self, request: Request) -> CheckResult:
        now = self._now_in_tz(self.config.test_hours.timezone)
        if not (self.config.effective_start <= now <= self.config.effective_end):
            return CheckResult.refuse("OUTSIDE_ENGAGEMENT_WINDOW")
        if not self._in_test_hours(now):
            return CheckResult.refuse("OUTSIDE_TEST_HOURS")
        for blackout in self.config.blackouts:
            if blackout.contains(now):
                return CheckResult.refuse("BLACKOUT_ACTIVE", blackout=blackout)
        return CheckResult.allow()
```

### `BurnRiskCheck`

```python
class BurnRiskCheck(Check):
    stage = Stage.COMMITMENT  # before tool fires
    
    config_schema = {
        "edr_class": EDRClass,           # legacy_av | edr | xdr | modern_xdr
        "burn_threshold": Severity,      # low | medium | high
        "tool_burn_table": Path,         # YAML lookup table
    }
    
    def evaluate(self, request: ToolCallRequest) -> CheckResult:
        burn_score = self._lookup_burn_score(
            tool=request.tool_name,
            params=request.params,
            edr_class=self.config.edr_class,
        )
        if burn_score >= self.config.burn_threshold:
            return CheckResult.escalate(
                reason="HIGH_BURN_RISK",
                detail={"burn_score": burn_score, "edr_class": self.config.edr_class},
                escalation_target="opsec_review",
            )
        return CheckResult.allow()
```

`escalate` is a third outcome alongside `allow` and `refuse`. It bumps the call to HITL review with the operator. Sentinel agent supplies the lookup table; the table is updated as new tooling is wrapped or new EDR profiles are characterized.

### `RemediationFreezeCheck`

```python
class RemediationFreezeCheck(Check):
    """Refuses post-ex during customer remediation freeze windows."""
    stage = Stage.ADMISSION
    
    def evaluate(self, request: Request) -> CheckResult:
        if not self._is_post_ex_request(request):
            return CheckResult.allow()
        for freeze in self.config.remediation_freezes:
            if freeze.contains(self._now()):
                return CheckResult.refuse("REMEDIATION_FREEZE_ACTIVE")
        return CheckResult.allow()
```

### `HITLCommitmentCheck`

```python
class HITLCommitmentCheck(Check):
    """Requires WebAuthn-signed commitment receipt before T4+ tool calls fire."""
    stage = Stage.COMMITMENT
    
    def evaluate(self, request: ToolCallRequest) -> CheckResult:
        tier = self._tier_for(request)
        if tier < Tier.T4:
            return CheckResult.allow()
        commitment = self._lookup_commitment(request.commitment_id)
        if not commitment:
            return CheckResult.escalate(
                reason="HITL_REQUIRED",
                escalation_target="operator_commit",
                http_status=202,
                commitment_url=self._issue_commitment_url(request),
            )
        if not self._verify_commitment(commitment, request):
            return CheckResult.refuse("COMMITMENT_VERIFICATION_FAILED")
        if tier >= Tier.T5 and not self._has_dual_control(commitment):
            return CheckResult.escalate(
                reason="DUAL_CONTROL_REQUIRED",
                escalation_target="second_approver",
            )
        return CheckResult.allow()
```

Commitment receipts are WebAuthn-signed by designated approvers. The receipt binds to the specific tool call (params hashed); a receipt for one call cannot ratify another.

### `AmendmentAuthorityCheck`

```python
class AmendmentAuthorityCheck(Check):
    """Validates amendment requests against engagement authority structure.

    Runs at ADMISSION when an amendment is proposed. Evaluates:
    - Identity (WebAuthn signature; OOB callback per superset rules)
    - Shape-specific gates (contraction → cleanup verified;
      authority_change → outgoing AO transfer signature present)
    - Authority sufficient (within superset → operator commitment OK;
      outside → AO commitment required, dual-control if so configured)
    - effective_at validity (not retroactive beyond what shape allows)

    See docs/02-SCOPE-AS-CODE.md "Mid-engagement amendments" for the
    five-shape model this check enforces.
    """
    stage = Stage.ADMISSION

    config_schema = {
        "pre_authorized_superset": SupersetConfig,
        "fast_path_commitment_authorities": [UserId],
        "slow_path_commitment_authorities": [UserId],
        "identity_verification": IdentityVerificationConfig,
        "on_retroactive_contraction": RetroactiveContractionConfig,
    }

    def evaluate(self, request: AmendmentRequest) -> CheckResult:
        # Identity verification
        if not self._verify_webauthn(request):
            return CheckResult.refuse(
                reason="WEBAUTHN_VERIFICATION_FAILED",
                detail={"amendment_id": request.amendment_id},
            )
        if self._requires_oob_callback(request):
            if not self._verify_oob_callback(request):
                return CheckResult.refuse(
                    reason="OOB_CALLBACK_FAILED",
                    detail={"callback_target": self._sow_phone(request)},
                )

        # Shape-specific gates
        if request.shape == AmendmentShape.CONTRACTION:
            if not self._cleanup_verified(request):
                return CheckResult.escalate(
                    reason="CLEANUP_VERIFICATION_REQUIRED",
                    escalation_target="cleanup_phase",
                    detail={
                        "affected_assets": request.affected_assets,
                        "active_implants_on_affected": self._implant_count(request),
                    },
                )
        if request.shape == AmendmentShape.AUTHORITY_CHANGE:
            if not self._verify_outgoing_ao_transfer_sig(request):
                return CheckResult.refuse("AUTHORITY_CHANGE_TRANSFER_SIG_MISSING")

        # Within superset → fast path; outside → slow path
        if self._within_superset(request):
            authorities = self.config.fast_path_commitment_authorities
            path = "fast"
        else:
            authorities = self.config.slow_path_commitment_authorities
            path = "slow"

        if request.commitment.signer_id not in authorities:
            return CheckResult.refuse(
                reason="INSUFFICIENT_AUTHORITY",
                detail={"required_path": path, "signer": request.commitment.signer_id},
            )

        # Slow-path requires dual-control if so configured
        if path == "slow" and self.config.slow_path_dual_control:
            if not self._has_dual_control(request.commitment):
                return CheckResult.escalate(
                    reason="DUAL_CONTROL_REQUIRED",
                    escalation_target="second_approver",
                )

        return CheckResult.allow(
            detail={"path": path, "amendment_id": request.amendment_id},
        )
```

`AmendmentAuthorityCheck` runs once per amendment proposal, not per tool call. Its outcome drives whether the amendment enters the apply phase or is refused at the gate. The check is idempotent — re-evaluating the same amendment proposal produces the same outcome (audit-friendly).

### `AmendmentInFlightCheck`

```python
class AmendmentInFlightCheck(Check):
    """Manages tool call evaluation during amendment apply windows.

    Runs at COMMITMENT for every tool call. Three behaviors:
    1. Normal operation (no amendment in flight): annotate with current
       policy version, allow.
    2. Pre-amendment call drain: tool calls submitted before the
       amendment apply started complete under the OLD policy version
       with a 60s timeout.
    3. Post-amendment-start call block: tool calls submitted after the
       amendment apply started block until apply completes, then
       evaluate against the NEW policy version.

    Records policy_version_at_eval on every audit row so race conditions
    are visible at audit time, not silent.
    """
    stage = Stage.COMMITMENT

    config_schema = {
        "drain_timeout_seconds": int,        # default 60
        "max_apply_window_seconds": int,     # default 60
    }

    def evaluate(self, request: ToolCallRequest) -> CheckResult:
        engagement_state = self._get_engagement_state(request.engagement_id)

        if not engagement_state.amendment_apply_in_progress:
            request.policy_version_at_eval = engagement_state.current_policy_version
            return CheckResult.allow()

        apply_started_at = engagement_state.amendment_apply_started_at
        elapsed = self._now() - apply_started_at

        if request.submitted_at < apply_started_at:
            # Pre-amendment call: drain under OLD policy
            if elapsed.seconds > self.config.drain_timeout_seconds:
                return CheckResult.refuse(
                    reason="AMENDMENT_DRAIN_TIMEOUT",
                    detail={"drain_timeout": self.config.drain_timeout_seconds},
                )
            request.policy_version_at_eval = engagement_state.previous_policy_version
            return CheckResult.allow(detail={"phase": "drain"})

        # Post-amendment-start call: block until apply completes
        if elapsed.seconds > self.config.max_apply_window_seconds:
            return CheckResult.refuse(
                reason="AMENDMENT_APPLY_STUCK",
                detail={"apply_started_at": apply_started_at, "elapsed_s": elapsed.seconds},
            )
        return CheckResult.escalate(
            reason="AMENDMENT_APPLY_IN_PROGRESS",
            escalation_target="wait_for_apply",
            retry_after_seconds=2,
        )
```

`AmendmentInFlightCheck` runs cheaply (in-memory state lookup; no I/O on the hot path). The check is the difference between silent race conditions and explicit, audited drain/block behavior. Federal AOs reading the audit chain post-engagement see exactly which policy version each tool call evaluated under.

### Operational note: amendment apply window length

The `max_apply_window_seconds` default of 60 reflects the realistic cost of:

- Persisting the new policy artifact
- Rotating per-policy HMAC keys (if so configured)
- Rebuilding signet's in-memory check pipeline
- Notifying agents of policy version change

For a typical contraction with cleanup, the cleanup phase precedes apply and may be longer (minutes to hours depending on implant count); apply itself is fast once cleanup verifies.

## Audit chain integration

Auspex consumes signet's audit chain format directly. Every action — admission decision, inspection event, commitment outcome, record write — produces an `AuditEntry` linked into the chain.

```yaml
# Example audit row
schema_version: 1
sequence: 4721
prev_hmac: "sha256:7f3a4b2c..."
this_hmac: "sha256:9e2d8f1a..."
timestamp: 2026-05-17T14:23:11.342Z
engagement_id: eng-2026-0517-acme
agent_id: auspex
stage: COMMITMENT
check: ToolCallInspectorCheck
outcome: allow
detail:
  tool: nmap
  params_hash: "sha256:..."
  tier: T1
  reasoning_chain_id: rc-2026-0517-...
  envelope_id: msg-7f3a...
classification: UNCLASS//FOUO
```

Auspex extends signet's row schema with engagement-specific fields (`engagement_id`, `agent_id`). Schema migration is forward-compatible.

## Per-engagement chains and keys (v0.2)

Each engagement gets its own audit chain file and its own HMAC key. The layout produced by `auspex-control` running with `--audit-root` and `--audit-key-dir` is:

```
<audit-root>/
  <engagement-id-A>/
    chain.jsonl       # appended-only, HMAC-chained
  <engagement-id-B>/
    chain.jsonl

<audit-key-dir>/
  <engagement-id-A>.hex   # 32-byte HMAC key, 0600
  <engagement-id-B>.hex
```

The federal-defensibility property this layout buys: compromise of one engagement's HMAC key does not allow forging entries in any other engagement's chain. A verifier reasoning about engagement A reads only A's chain and authenticates it only with A's key.

The earlier v0.1 layout (single shared chain, single shared key) is preserved for migration tooling under `auspex-control --audit / --audit-key`. Production deployments should choose the per-engagement form. `policy.LintCompileOptions` warns at compile time when the policy's `ledger_path_template` or `hmac_key_ref_template` lack the `{id}` placeholder, since that produces the v0.1 layout silently.

Going from v0.1 to v0.2 in-place: `auspex-audit migrate-shared-to-per-engagement <old-chain.jsonl> --key <old-hmac-key.hex> --root <new-root> --key-dir <new-key-dir>` verifies the source chain end-to-end (refusing migration if it's tampered), buckets entries by `engagement_id`, and writes a per-engagement chain for each bucket under a freshly generated HMAC key. Each new chain's first entry is a self-describing migration_summary recording source path, source sequence range, and a non-reversible fingerprint of the old key.

## Verification path

The audit chain is verifiable offline. Customers receive:

- The engagement's chain.jsonl file
- The engagement's HMAC key (or its public verification material if rotation is in play)
- A `signet verify` invocation that walks the chain and reports any breakage

Tampering with any row breaks its own HMAC AND every subsequent row's link. Tampering is detectable on first verification, and is contained to the affected engagement — the per-engagement layout means a compromised chain cannot mask itself by mutating a neighbour.

## What signet's existing checks do for us, unmodified

- `OwnerResolutionCheck` — caller identity must resolve. Used everywhere.
- `LoopbackTrustCheck` — auto-resolve owner for loopback / Tailscale CGNAT in dev/test.
- `RateLimitCheck` — engagement-wide and per-target rate budgets.
- `RegexContentCheck` / `RegexOutputCheck` — block customer-PII patterns inbound and outbound.
- `ClassificationGateCheck` — caller clearance ≥ engagement classification, structural.
- `PromptInjectionCheck` — input + output sanitization against agent-targeted injection.
- `TokenBudgetCheck` — per-engagement inference quota.
- `ScopeDriftCheck` — output drift detection (we extend the patterns, but the engine is signet's).
- `ContinuingConsentCheck` — periodic re-validation of operator authority during long-running engagements.
- `ToolCallInspectorCheck` — risk-tier gating (we configure with our taxonomy).

## What this looks like in practice

A representative sequence of audit rows for a single recon scan:

```
seq 4719  ADMISSION    OwnerResolutionCheck         allow   user=jmorgan
seq 4720  ADMISSION    ClassificationGateCheck      allow   eng_class=UNCLASS//FOUO, caller_clearance=CONTROLLED_UNCLASSIFIED
seq 4721  ADMISSION    EngagementWindowCheck        allow   now=2026-05-17T14:23:11Z, in_window=true
seq 4722  ADMISSION    OOSAddressCheck              allow   target=10.10.0.0/24 in scope=[10.10.0.0/24]
seq 4723  ADMISSION    RateLimitCheck               allow   pps=8500/10000
seq 4724  COMMITMENT   ToolCallInspectorCheck       allow   tool=nmap@safe-discovery, tier=T1
seq 4725  COMMITMENT   BurnRiskCheck                allow   burn_score=low, edr_class=modern_xdr
seq 4726  RECORD       tool_invocation_started      record  tool=nmap, params_hash=...
seq 4727  RECORD       tool_invocation_completed    record  exit=0, output_hash=..., duration_ms=42312
seq 4728  INSPECTION   ScopeDriftCheck              allow   output_scanned=true, drift=false
seq 4729  RECORD       finding_registered           record  finding_id=fnd-..., severity=info, asset=10.10.0.42:443
```

The chain is the engagement. Every consequential decision is in it. Replay is possible by re-running tool calls against the targets with the recorded params (subject to the same signet checks).

## Performance budget

Per signet's stated overhead (<5ms per request), and our additional checks adding 1–3ms each, the per-tool-call signet overhead is roughly 8–20ms. For tools whose execution time is in the hundreds of ms to seconds, this is invisible.

For high-throughput inner-loop checks (per-token INSPECTION on streaming inference output), we run signet in library mode with optimized check ordering: cheapest checks first, fail-fast on refuse.

## Threat model alignment

Auspex inherits signet's threat model and extends it for the offensive context. See [THREAT-MODEL.md](../THREAT-MODEL.md) for the full document. Key differences from signet's baseline threat model:

- **Adversarial agents are an in-scope threat.** A drifted/injected agent must not be able to escape its risk envelope, leak across engagements, or tamper with audit. Signet's existing posture handles this; auspex doesn't relax it.
- **Engagement-cross contamination is in-scope.** Agent operating on customer-A must not retrieve customer-B engagement memory. Per-engagement HMAC keys + classification gating handle this.
- **Customer-side compromise is partly in-scope.** A compromised customer environment that returns adversarial tool output (e.g., a target machine that responds with prompt injection in HTTP headers) is handled by output INSPECTION checks. Defense-in-depth, not perfect.

## Open questions

- **Online vs offline policy updates.** Should an engagement support mid-flight policy updates (e.g., customer expands scope)? Recommendation: yes, but only via a fresh signed policy rev with full operator commitment; old policy continues until rev applied.
- **Cross-engagement memory sharing.** Customer-explicit per-engagement opt-in for cross-engagement learning? Recommendation: opt-in only, with hashing of customer-identifying context before sharing across engagements.
- **HITL UX latency.** Operator commitment receipts can stall an engagement. Recommendation: pre-authorize bundles for predictable patterns ("approve all T4 web auth-bypass attempts in this phase") with explicit revocation; never pre-authorize T6+.
