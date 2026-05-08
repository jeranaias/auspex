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

1. **Spec.** Schema, risk-tier table, burn-class table, side-effects.
2. **Implementation.** Native binary + MCP server.
3. **Test corpus.** Known-input/known-output cases, including refusal cases.
4. **Sentinel update.** BurnRiskCheck table entries added.
5. **Evidence schema.** What evidence the tool produces; how it's bundled.
6. **Documentation.** Operator-facing usage notes.
7. **Customer beta.** At least one customer engagement uses the wrapper before promotion to GA.

CI runs the test corpus against every PR. New wrappers ship behind a feature flag until customer beta complete.

## Open questions

- **Should we wrap every operator tool, or pick the canonical set?** Recommendation: canonical set in v1 (above), customer-driven additions thereafter.
- **Burp Pro license bundling.** Customer-provided vs auspex-bundled. Recommendation: customer-provided, with auspex-supplied license-management automation as an enterprise feature.
- **MCP version pinning.** MCP spec is evolving. Recommendation: pin to 2024-11 spec for v1; revisit per spec maturity.
