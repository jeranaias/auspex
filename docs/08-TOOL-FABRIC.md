# 08 — Tool Fabric

> Wrap operator tooling as MCP servers with strict schemas. Every call goes through signet COMMITMENT. No agent shells out.

## Why MCP

Model Context Protocol (Anthropic, 2024) has emerged as the de-facto standard for agent-to-tool interfaces. Adopting it gets us:

- Native compatibility with current and future LLM tool-use APIs
- Schema-first tool definitions (validated structure)
- Capability negotiation
- A growing ecosystem of MCP-compatible clients (Claude Code, Continue, Cursor, etc.)
- Operators can attach their MCP-compatible local tools to the auspex orchestrator with no glue code

Auspex extends MCP with auspex-specific metadata (risk tier, burn-class, per-engagement cred-store integration). The extensions are namespaced and don't break stock MCP clients.

## Wrapper inventory (v1)

| Tool | Wrapper | Native lang | MCP server | Tier coverage |
|---|---|---|---|---|
| `nmap` | `nmap-mcp` | Go | `localhost:7011` | T1, T2 |
| `masscan` | `masscan-mcp` | Go | `localhost:7012` | T2 |
| `httpx` | `httpx-mcp` | Go | `localhost:7013` | T1, T2 |
| `ffuf` | `ffuf-mcp` | Go | `localhost:7014` | T2 |
| `gobuster` | `gobuster-mcp` | Go | `localhost:7015` | T2 |
| `nuclei` | `nuclei-mcp` | Go | `localhost:7016` | T3 |
| `subfinder` | `subfinder-mcp` | Go | `localhost:7017` | T0 |
| `amass` | `amass-mcp` | Go | `localhost:7018` | T0, T1 |
| `gowitness` | `gowitness-mcp` | Go | `localhost:7019` | T2 |
| `testssl` | `testssl-mcp` | Python | `localhost:7020` | T2 |
| `wafw00f` | `wafw00f-mcp` | Python | `localhost:7021` | T2 |
| `whatweb` | `whatweb-mcp` | Ruby/wrapper | `localhost:7022` | T2 |
| `searchsploit` | `searchsploit-mcp` | Python | `localhost:7023` | T0 |
| `burp` | `burp-mcp` | Java/wrapper | `localhost:7030` | T2–T5 |
| `zap` | `zap-mcp` | Java/wrapper | `localhost:7031` | T2–T4 |
| `sqlmap` | `sqlmap-mcp` | Python | `localhost:7032` | T3–T5 |
| `bloodhound-ce` | `bloodhound-mcp` | Python | `localhost:7040` | T1 (query only) |
| `sharphound` | `sharphound-mcp` | Python (wrapper) | `localhost:7041` | T2 |
| `bloodhound.py` | `bloodhound-py-mcp` | Python | `localhost:7042` | T2 |
| `netexec` | `netexec-mcp` | Python | `localhost:7050` | T2–T5 |
| `impacket-suite` | `impacket-mcp` | Python | `localhost:7051` | T3–T6 |
| `certipy` | `certipy-mcp` | Python | `localhost:7052` | T3–T6 |
| `responder` | `responder-mcp` | Python | `localhost:7053` | T4 (engagement-explicit) |
| `sliver` | `sliver-mcp` | Go | `localhost:7060` | T5–T6 |
| `mythic` | `mythic-mcp` | Python | `localhost:7061` | T5–T6 |
| `havoc` | `havoc-mcp` | Python | `localhost:7062` | T5–T6 |
| `kb` | `kb-mcp` | Python | `localhost:7080` | n/a (knowledge) |
| `cred-store` | `cred-store-mcp` | Go | `localhost:7090` | n/a (vault) |

This is the v1 wrap target. New wrappers per quarter based on customer demand.

## Wrapper anatomy

Each wrapper is:

1. A small native binary or script that adapts the tool's CLI/API to MCP
2. A schema file declaring tool capabilities, parameters, output shape
3. A risk-tier annotation per tool/parameter combination
4. A burn-class annotation per tool/parameter combination (feeds BurnRiskCheck)
5. An OPSEC pre-flight hook (Sentinel review)
6. An evidence-bundle hook (writes raw outputs to engagement evidence with HMAC)
7. A cleanup-obligations declaration — which side-effects the wrapper can produce, how each is reversed, how reversal is verified. See "Cleanup obligations" section below.

### Example: `nmap-mcp`

```yaml
# nmap-mcp.yaml
name: nmap
version: 0.1.0
mcp_protocol_version: "2024-11"

tools:
  - name: nmap_safe_discovery
    description: |
      SYN scan against discovered hosts on common ports. Conservative timing.
      Suitable for initial discovery without aggressive signal.
    risk_tier: T1
    burn_class: low
    parameters:
      type: object
      required: [target]
      properties:
        target:
          type: string
          description: "Target IP, CIDR, or hostname"
        ports:
          type: string
          default: "21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5432,8080,8443"
        timing:
          type: string
          enum: [T1, T2, T3]
          default: T2
    expected_duration_seconds: 60
    side_effects: ["target_traffic"]

  - name: nmap_full_port_scan
    description: |
      Full TCP port scan. Higher signal; requires scope and rate budget compliance.
    risk_tier: T2
    burn_class: medium
    parameters:
      type: object
      required: [target]
      properties:
        target:
          type: string
        timing:
          type: string
          enum: [T2, T3, T4]
          default: T3
        version_detect:
          type: boolean
          default: false
        os_detect:
          type: boolean
          default: false
    expected_duration_seconds: 600
    side_effects: ["target_traffic", "logged_in_target_firewall"]

  - name: nmap_aggressive
    description: |
      -A scan. Loud. Use only when burn-risk acceptable.
    risk_tier: T2
    burn_class: high
    parameters:
      ...
    expected_duration_seconds: 1200
    side_effects: ["target_traffic", "high_signal_in_edr", "version_probe"]
```

The agent invokes `nmap_safe_discovery`, not `nmap` directly. This is the difference between "the agent has access to nmap" and "the agent has access to a specific, signet-gated, OPSEC-vetted use of nmap." Both make engineering sense; only the second makes federal-procurement sense.

## Risk tier and burn class — separate axes

| Risk tier | Reversibility, scope of effect |
|---|---|
| T0–T2 | Recon side, generally reversible |
| T3 | Vuln check, generally reversible |
| T4 | Read-side exploit, no write |
| T5 | Write-side exploit, reversible w/ effort |
| T6 | Post-ex, reversible w/ care |
| T7 | Destructive, not reversible |

| Burn class | Detectability against EDR class |
|---|---|
| low | Routine traffic, unlikely to alert |
| medium | Pattern that might alert sensitive EDR |
| high | Likely to alert modern EDR |
| critical | Will alert + retain forensic IOCs |

These are independent. A T2 tool can be high-burn (e.g., aggressive nmap profile against a sensitive EDR) and a T5 tool can be low-burn (e.g., a quiet RCE against an unmonitored asset). Operator policy decides escalation thresholds for each axis independently.

## Cleanup obligations

> Every wrapper that can produce engagement-side artifacts declares them. The engagement's `cleanup_required` table is built from these declarations. Without this, the contraction-with-cleanup state machine from [02-SCOPE-AS-CODE.md](02-SCOPE-AS-CODE.md) cannot verify completion, and Sentinel's `CleanupVerificationAdvisory` from [03-AGENT-ROLES.md](03-AGENT-ROLES.md) cannot reason.

Risk tier captures *what permission was needed*. Burn class captures *how loud it was*. Cleanup obligations capture *what was left behind that has to be removed before the engagement closes (or contracts)*.

### Artifact taxonomy

Wrappers declare the artifacts they can produce. Each artifact has a `kind`, a cleanup `method`, a `verification` predicate, and a scope.

| Kind | Description | Default cleanup method | Verification |
|---|---|---|---|
| `implant` | C2 implant deployed on a target | C2-specific retire (sliver_implant_retire, mythic_implant_retire, ...) | No callback for N hours |
| `account` | User/service account created | Native account deletion | LDAP/SAM enumeration shows absence |
| `credential` | Credential harvested (cleartext, hash, ticket, cert) | Vault flush + customer rotation request if applicable | Cred-store entry removed; customer confirms rotation |
| `persistence_registry` | Registry key for persistence (Run, RunOnce, services) | Native key deletion | Registry enumeration shows absence |
| `persistence_scheduled_task` | Scheduled task (Windows) or cron entry (Unix) | Native task deletion | Task enumeration shows absence |
| `persistence_service` | Installed service | Native stop + uninstall | Service enumeration shows absence |
| `persistence_certificate` | Certificate enrolled for auth (e.g., ADCS abuse) | Certificate revocation | CRL/OCSP confirms revocation |
| `persistence_gpo_mod` | GPO modification | Revert via gpupdate from saved state | GPO enumeration shows original state |
| `file` | File written to target filesystem | Deletion + secure overwrite if forensic concern | Filesystem enumeration shows absence |
| `network_session` | Active network session (SMB, RDP, etc.) | Native session terminate | Session enumeration shows absence |
| `process` | Process started on target | Native termination | Process enumeration shows absence |
| `tunnel` | Network tunnel (SOCKS, port-forward, VPN) | Native teardown | Connection enumeration shows absence |
| `log_marker` | Test marker injected into target logs (intentional) | Customer-side retention; no removal | N/A — explicitly retained |

The taxonomy is extensible. New artifact kinds add via the wrapper SDK with a default cleanup method and verification predicate. Sentinel maintains the master registry.

### Wrapper schema additions

```yaml
# Example: sliver_implant_deploy wrapper schema (excerpt)
tools:
  - name: sliver_implant_deploy
    risk_tier: T6
    burn_class: medium
    parameters:
      type: object
      required: [target_host, implant_profile]
    expected_duration_seconds: 180
    side_effects: [target_traffic, implant_dropped, callback_initiated]

    produces_artifacts:
      - kind: implant
        scope: per_target_host
        cleanup:
          method: sliver_implant_retire
          method_params:
            via_session: true              # task implant to remove itself
            fallback_method: manual_retrieval
        verification:
          predicate: implant_no_callback
          timeout_hours: 24
        cleanup_required_for:
          - engagement_close
          - scope_contraction_affecting_target_host

      - kind: file
        scope: per_target_host
        path_pattern: "%TEMP%\\*.exe"      # implant binary location
        cleanup:
          method: file_delete
          secure_overwrite: false
        verification:
          predicate: file_absent
        cleanup_required_for:
          - engagement_close
          - scope_contraction_affecting_target_host

      - kind: persistence_registry
        scope: per_target_host
        condition: "params.persistence_method == 'registry_run'"
        registry_key: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        value_name: "<sliver-generated>"
        cleanup:
          method: registry_value_delete
        verification:
          predicate: registry_value_absent
        cleanup_required_for:
          - engagement_close
          - scope_contraction_affecting_target_host

  - name: sliver_implant_retire
    risk_tier: T6                          # itself a T6 op (touches target)
    burn_class: low
    cleanup_only: true                     # exists ONLY to satisfy cleanup obligations
    consumes_artifacts:
      - kind: implant
        from_tool: sliver_implant_deploy
```

The `cleanup_only: true` flag distinguishes wrappers whose sole purpose is artifact retirement. These wrappers are permitted regardless of certain policy gates — specifically, scope contraction does not block cleanup of artifacts the engagement itself created, since blocking cleanup is the worse outcome than allowing one final scoped operation against a contracting asset.

### How the engagement's `cleanup_required` table is built

When a wrapper produces an artifact, the orchestrator writes a row:

```sql
INSERT INTO cleanup_required (
  engagement_id, artifact_kind, scope_handle, produced_by_invocation,
  cleanup_method, verification_predicate, required_for, status
) VALUES (
  'eng-2026-0517-acme', 'implant', 'host:10.10.0.42',
  'inv-2026-0521-101422-sliver-9e2d',
  'sliver_implant_retire', 'implant_no_callback',
  ARRAY['engagement_close', 'scope_contraction_affecting_host:10.10.0.42'],
  'pending'
);
```

The table is consulted at:

- **Engagement close.** All `cleanup_required` rows must be `verified` before transition to `closed`.
- **Scope contraction.** Filter for rows whose `required_for` includes the contracting scope; all must be `verified` before contraction transitions out of `contraction_pending`.
- **Sentinel `CleanupVerificationAdvisory`.** Sentinel reads this table when generating advisories for `AmendmentAuthorityCheck`'s cleanup gate.

### Cleanup verification flow

1. Charon (or other producing agent) initiates cleanup via the appropriate `cleanup_only` wrapper.
2. Wrapper executes cleanup; emits structured outcome.
3. Orchestrator runs the verification predicate. `implant_no_callback` waits the configured timeout, then queries the C2. `file_absent` issues a target-side file enumeration via a cleanup-only file-list wrapper.
4. On verification success, `cleanup_required.status → verified`. Audit row written.
5. On verification failure, row stays `pending` with last-attempt timestamp. Engagement cannot close or contract until resolved.

Verification timeouts are deliberately conservative — implant retirement waits 24 hours of no-callback before declaring success, defending against intermittent connectivity that might falsely signal a successful retirement. Federal-grade conservative; commercial customers may negotiate shorter timeouts in their engagement policy.

### Operator escalation when cleanup is not auspex's to perform

Some artifacts cannot be cleaned by us — e.g., a credential we harvested that the customer must rotate. The wrapper schema declares this:

```yaml
produces_artifacts:
  - kind: credential
    cleanup:
      method: cred_store_flush
      additional_action: customer_rotation_request
      additional_action_blocking: true     # engagement cannot close until customer confirms
    verification:
      predicate: customer_rotation_confirmed
```

For these artifacts, the engagement's deliverable explicitly lists "credentials requiring customer rotation" with timeline expectations. The customer's confirmation receipt is part of the engagement audit chain.

### Anti-pattern: cleanup-only abuse

`cleanup_only: true` is privileged. To prevent abuse, the orchestrator validates:

- The wrapper is consuming an artifact previously produced by the engagement (cross-reference `cleanup_required.produced_by_invocation`)
- The cleanup target scope is the same as or a subset of the production scope
- The cleanup invocation runs within the engagement's audit chain (no out-of-band cleanup operations)

A wrapper claiming `cleanup_only: true` that doesn't satisfy these is treated as a normal new operation and goes through full signet gating. Abuse attempts produce explicit audit rows for forensic review.

### What this enables

- **Contraction with active implants is structurally blocked.** Customer requests scope contraction on day 11; `cleanup_required` has three implant rows on hosts in the contracting subnet; `AmendmentAuthorityCheck` refuses transition until those are verified-cleaned. The engagement enters `contraction_pending` and Charon executes retirement, with Sentinel cross-checking via `CleanupVerificationAdvisory`.
- **Engagement close is structurally blocked on dirty state.** No engagement transitions to `closed` with pending cleanup. Operator must resolve every artifact.
- **Customer audit reconstructibility.** Customer six months later can answer "what did auspex leave behind, and how was it removed" by walking `cleanup_required` joined to the audit chain.

### Failure modes this prevents

| Without cleanup obligations | With cleanup obligations |
|---|---|
| Implant left on customer host after contraction | Contraction blocks until implant retired and verified |
| Account left in customer AD after engagement close | Engagement cannot close with pending account row |
| Persistence survives engagement | Each persistence kind has typed cleanup; cannot close without all verified |
| "What did you leave behind?" is unanswerable | `cleanup_required` joined with audit chain answers it deterministically |

## Parameter sanitization

Every wrapper validates parameters against schema before invocation. Out-of-schema values are refused. Special concerns:

- **Target validation.** Resolved IPs/hostnames cross-checked against engagement scope at the wrapper level (defense-in-depth with signet ADMISSION). A wrapper that received a legal-looking target the signet check missed (e.g., a hostname that resolves to an OOS IP) should refuse before invoking the tool.
- **Path validation.** No filesystem paths from agent input. Wrappers manage their own working directories; agents reference output handles, not paths.
- **Credential injection prevention.** Credentials enter wrappers via cred-store handles, not parameter values. The wrapper resolves the handle in a privileged context the agent cannot reach.
- **Shell metacharacter prevention.** Wrappers do not invoke shells. They invoke binaries directly with arg arrays. Parameter values are not interpolated into shell command lines.

## Evidence handling

Each tool invocation produces an evidence bundle:

```
engagements/eng-2026-0517-acme/evidence/
  inv-2026-0517-093442-nmap-7f3a/
    manifest.yaml      # tool, params, start, end, exit, owner, signet_seq
    stdout.log
    stderr.log
    output.xml         # structured nmap output
    bundle.sig         # detached signature over canonical bundle hash
```

`bundle.sig` is computed over a canonical Merkle hash of the bundle contents. Tampering with any file in the bundle breaks the signature. The signet audit chain references the bundle hash.

## C2 wrappers — extra discipline

Sliver, Mythic, Havoc wrappers have additional constraints:

- **Per-engagement implant config.** Implant build per engagement, never reused across engagements. Implant fingerprints captured in evidence.
- **Mandatory Sentinel pre-flight.** Every C2 task is reviewed by Sentinel before submission, regardless of risk tier.
- **Cleanup hook integration.** End-of-engagement cleanup verification hits the C2 to confirm all implants are retired and all tasks completed/cancelled.
- **EDR signature audit.** When the C2 wrapper learns of a detection signature for an implant or task pattern, it broadcasts an updated burn-class table entry for BurnRiskCheck.

## Custom tool integration

Operators with custom tooling can register wrappers. Auspex provides:

- A wrapper SDK (`auspex-wrapper-sdk`) — Go and Python libraries
- A registration CLI (`auspex tools register <wrapper.yaml>`)
- A wrapper validation suite (schema, signet integration, burn-class declaration)
- A staging mode (custom wrappers run with `audit-only` signet posture until promoted)

Custom wrappers must declare their risk tier and burn class. Operators are responsible for accuracy. Sentinel's burn-class table accumulates operator submissions and Thornveil-curated baselines.

## Tool drift detection

Tools update. Behavior changes. We track:

- Tool binary version per invocation (recorded in evidence manifest)
- Schema version per wrapper
- Test corpus per wrapper — golden-master tests run against known targets in CI
- Runtime divergence detection — when a tool's output shape diverges from the schema, the wrapper raises and the engagement pauses

## Sandbox and isolation

Each wrapper runs in a per-engagement sandbox:

- Container (Docker/Podman) with engagement-scoped network egress
- Egress allowlist matches engagement scope
- No filesystem access outside `/work/<inv-id>/`
- No network access to any address not in `engagement.signet.yaml.scope.in_scope`
- No environment variables that leak engagement A creds into engagement B

Sandbox enforcement is at the OS level (network namespaces, AppArmor/SELinux). The wrapper itself is not trusted; its sandbox is the trust boundary.

## Performance considerations

Wrapper overhead is intentionally non-zero (validation, sandbox, evidence write, audit chain). Budget:

- Wrapper validation: 5–20 ms
- Sandbox setup (warm pool): 50 ms
- Sandbox setup (cold start): 500 ms
- Evidence write: 5–30 ms
- Audit chain write: 5 ms

Total wrapper overhead per invocation: 65–90 ms warm, 545–570 ms cold. Negligible vs typical tool runtime (seconds to minutes).

Warm sandbox pools maintained per engagement to amortize cold-start.

## Wrapper development pipeline

For each new wrapper:

1. **Spec.** Schema, risk-tier table, burn-class table, side-effects, **produces_artifacts table** with cleanup methods and verification predicates.
2. **Implementation.** Native binary + MCP server.
3. **Cleanup-only companion wrapper(s).** Every wrapper that produces non-trivial artifacts requires at least one `cleanup_only: true` companion that consumes those artifacts. Cleanup wrappers ship together with their producers; a producer wrapper without a matching cleanup companion does not pass review.
4. **Test corpus.** Known-input/known-output cases, including refusal cases AND cleanup verification cases (artifact produced → cleanup invoked → verification passes; cleanup fails → engagement state correctly blocks).
5. **Sentinel update.** BurnRiskCheck table entries added; cleanup obligations table updated.
6. **Evidence schema.** What evidence the tool produces; how it's bundled.
7. **Documentation.** Operator-facing usage notes including cleanup expectations.
8. **Customer beta.** At least one customer engagement uses the wrapper end-to-end (including cleanup verification) before promotion to GA.

CI runs the test corpus against every PR. New wrappers ship behind a feature flag until customer beta complete.

## Open questions

- **Should we wrap every operator tool, or pick the canonical set?** Recommendation: canonical set in v1 (above), customer-driven additions thereafter.
- **Burp Pro license bundling.** Customer-provided vs auspex-bundled. Recommendation: customer-provided, with auspex-supplied license-management automation as an enterprise feature.
- **MCP version pinning.** MCP spec is evolving. Recommendation: pin to 2024-11 spec for v1; revisit per spec maturity.
