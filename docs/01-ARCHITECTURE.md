# 01 — Architecture

## Design principles

1. **The model is adversarial input.** Every model output crosses a trust boundary. No model output is taken as authoritative for a safety-relevant decision.
2. **Capability bounding over policy compliance.** We do not ask the model to follow rules; we make the rules unreachable from the model's action space.
3. **Scope is code, not prose.** SOW intake compiles to executable policy. Prose is for humans; the runtime sees structured rules.
4. **Audit is the product.** Federal customers buy auditability before they buy capability. Every consequential action produces a tamper-evident receipt.
5. **Wrap, don't reinvent.** We orchestrate operator tooling. We do not ship implants. EDR signatures are the operator's burden, not ours.
6. **Local-first by default.** mycelium for inference. Cloud is opt-in per engagement, never default.
7. **Modular and composable.** Each agent role, each tool wrapper, each check is independently replaceable. The platform is a substrate, not a monolith.

## High-level system diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                       OPERATOR INTERFACES                           │
│  ┌──────────────┐  ┌──────────────┐  ┌────────────────────────────┐ │
│  │  CLI (Go)    │  │  TUI (Rust)  │  │  Web Console (Next.js)     │ │
│  │  auspex-cli  │  │  ratatui     │  │  shadcn/ui + Tailwind      │ │
│  └──────┬───────┘  └──────┬───────┘  └─────────────┬──────────────┘ │
└─────────┼─────────────────┼────────────────────────┼────────────────┘
          │                 │                        │
          ▼                 ▼                        ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  ENGAGEMENT CONTROL PLANE                           │
│                                                                     │
│   SOW intake → scope-as-code compiler → engagement.signet.yaml      │
│   Engagement state machine (draft → authorized → active → closed)   │
│   Operator commitment receipts (HITL approvals)                     │
│   Engagement memory writes (Qdrant + Postgres)                      │
└──────────────────────────────────┬──────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────┐
│              SIGNET GATE (capability-bounded execution)             │
│                                                                     │
│  ADMISSION  → scope, classification, rate, owner, time-window       │
│  INSPECTION → scope-drift, classification-drift, PII, prompt-inj    │
│  COMMITMENT → tool-call risk-tier, HITL escalation, dual-control    │
│  RECORD     → tamper-evident HMAC-chained ledger, signed receipts   │
│                                                                     │
│  Custom checks: ROEViolationCheck, OOSAddressCheck, BurnRiskCheck   │
└──────────────────────────────────┬──────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      AGENT ORCHESTRATOR                             │
│                                                                     │
│  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌──────────────┐   │
│  │ Strategist│ │ Auspex  │ │Hephaestus│ │  Mercury │ │  Hekate    │ │
│  │ (Planner) │ │ (Recon) │ │  (Vuln) │ │  (Web)   │ │  (AD)      │ │
│  └─────────┘ └─────────┘ └─────────┘ └─────────┘ └──────────────┘   │
│  ┌─────────┐ ┌─────────┐ ┌─────────┐                                │
│  │  Charon │ │  Scribe │ │ Sentinel│  (Post-ex / Reporter / OPSEC)  │
│  │  (HITL+)│ │         │ │ (Watch) │                                │
│  └─────────┘ └─────────┘ └─────────┘                                │
│                                                                     │
│  Inter-agent bus: NATS JetStream                                    │
│  Shared memory: engagement RAG (Qdrant), structured state (PG)      │
└──────────────────────────────────┬──────────────────────────────────┘
                                   │
        ┌──────────────────────────┼──────────────────────────┐
        │                          │                          │
        ▼                          ▼                          ▼
┌─────────────────┐       ┌─────────────────┐       ┌──────────────────┐
│  TOOL FABRIC    │       │ KNOWLEDGE FABRIC│       │ INFERENCE FABRIC │
│                 │       │                 │       │                  │
│ MCP servers     │       │ NVD / CVE       │       │ mycelium (local) │
│ wrapping:       │       │ EPSS / KEV      │       │ rigrun (route by │
│  - nmap         │       │ ATT&CK / D3FEND │       │   classification)│
│  - ffuf         │       │ ExploitDB       │       │ Anthropic / OAI  │
│  - Burp/zap     │       │ Shodan / Censys │       │   (UNCLASS only) │
│  - BloodHound   │       │ MITRE CTI       │       │ Local distill    │
│  - NetExec      │       │ Engagement RAG  │       │   models         │
│  - Impacket     │       │ Org-specific    │       │                  │
│  - sqlmap       │       │   priors        │       │ All routed via   │
│  - nuclei       │       │                 │       │   signet PromptInj│
│  - Sliver C2    │       │                 │       │   + classification│
└─────────────────┘       └─────────────────┘       └──────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      EVIDENCE & AUDIT                               │
│                                                                     │
│  Tamper-evident HMAC-SHA256 chain (compatible with signet's format) │
│  Per-finding evidence bundle (signed, replayable)                   │
│  WORM-compatible storage backend (S3 Object Lock / immudb)          │
│  Engagement export: SARIF + custom federal report format            │
└─────────────────────────────────────────────────────────────────────┘
```

## Component responsibilities

### Operator Interfaces

Three surfaces for the same control plane API. Operators choose by preference and environment.

- **CLI (Go).** `auspex-cli` for scripting and CI integration. Fastest path for power users.
- **TUI (Rust + ratatui).** For air-gapped operator workstations. Mirrors mycelium's tactical UX style.
- **Web Console (Next.js + shadcn/ui).** For team leads and reporters. Engagement workspace, evidence browser, finding editor, ATT&CK heatmap.

All three speak gRPC + JSON-over-HTTPS to the Engagement Control Plane. Auth via SPIFFE/SPIRE for service-to-service, OIDC + WebAuthn for human users.

### Engagement Control Plane

The "brain" that owns engagement lifecycle. Stateful service. Postgres for engagement metadata, Qdrant for vector memory.

Responsibilities:

- SOW intake (PDF, structured form, or YAML)
- Scope-as-code compilation (see [02-SCOPE-AS-CODE.md](02-SCOPE-AS-CODE.md))
- Engagement state machine: `draft → authorized → active → paused → closed → archived`
- Operator commitment receipt management (HITL approvals for T4+ tool calls)
- Audit chain head-of-line tracking
- Engagement memory routing (which agents see what)

State machine transitions are themselves audited. You cannot move from `draft` to `active` without an authorized commitment receipt from a designated approver.

### Signet Gate

See [04-SIGNET-INTEGRATION.md](04-SIGNET-INTEGRATION.md) for full detail.

Auspex consumes signet as a library and as a sidecar:

- **Library mode** for in-process checks during agent reasoning loops (low-latency, cooperative)
- **Sidecar mode** for tool execution (out-of-process, fail-closed, cannot be bypassed by a compromised agent process)

We add custom checks that ship with auspex:

- `ROEViolationCheck` — engagement-specific Rules of Engagement enforcement
- `OOSAddressCheck` — out-of-scope IP/domain refusal
- `BurnRiskCheck` — flags tools/techniques known to burn IOCs in the target's EDR class
- `EngagementWindowCheck` — temporal scope enforcement
- `RemediationFreezeCheck` — refuses post-exploitation if customer is in remediation freeze window

### Agent Orchestrator

See [03-AGENT-ROLES.md](03-AGENT-ROLES.md) for role definitions.

Eight specialized agents. Each is a separate process with its own signet gate configuration (different role → different risk envelope). Inter-agent communication via NATS JetStream with structured envelopes:

```yaml
envelope:
  engagement_id: eng-2026-0517-acme
  from_agent: auspex.recon
  to_agent: auspex.vuln
  message_id: msg-7f3a...
  parent_message_id: msg-7f39...
  timestamp: 2026-05-17T14:23:11Z
  classification: UNCLASS
  payload:
    type: scan_complete
    asset: 10.10.0.42
    findings: [...]
  signature: <HMAC-SHA256>
```

All envelopes pass through signet INSPECTION before delivery. An agent that drifts produces a refused envelope; the recipient never sees it.

### Tool Fabric

Every external tool is exposed as an MCP (Model Context Protocol) server with a strict schema. The agent does not shell out. The agent calls a typed tool. Signet COMMITMENT inspects the tool call before execution.

See [08-TOOL-FABRIC.md](08-TOOL-FABRIC.md) for the wrapper inventory and risk-tier assignments.

### Knowledge Fabric

See [07-KNOWLEDGE-FABRIC.md](07-KNOWLEDGE-FABRIC.md).

Six knowledge sources, all fronted by a single retrieval API:

1. NVD/CVE with CVSS+EPSS+KEV joins
2. MITRE ATT&CK + D3FEND
3. ExploitDB and exploit availability metadata
4. OSINT (Shodan, Censys, crt.sh, etc.) with rate budgeting
5. MITRE CTI (threat actor TTPs)
6. Engagement memory (per-customer RAG over prior engagement evidence)

Retrieval is signet-gated for classification: classified engagement memory cannot be retrieved by an agent operating at a lower clearance.

### Inference Fabric

Three-tier routing via rigrun:

- **Tier A: mycelium local** for IL5+ and any engagement marked `data_must_stay_local: true`
- **Tier B: dedicated cloud** (single-tenant Anthropic enterprise / OAI Azure Government) for UNCLASS engagements where local capacity is constrained
- **Tier C: shared cloud** (default Anthropic/OAI) for plan-only / report-only operations on UNCLASS data

The router chooses based on the engagement's classification + the agent's current operation. Plan generation can be Tier C even when execution is Tier A. The router enforces this via signet checks; the agent cannot override.

### Evidence & Audit

Tamper-evident HMAC-SHA256 chain in the same format as signet's audit log. Each row links the prior row's HMAC; tampering with any row breaks all subsequent rows.

Per-finding evidence bundle:

```
findings/
  finding-2026-0517-acme-001/
    finding.yaml          # structured: title, severity, CVSS, ATT&CK
    evidence/
      command.log         # commands run, sanitized
      raw/                # raw tool output (signed)
      screenshots/        # if applicable
    audit-chain.jsonl     # per-row HMAC ledger
    receipt.sig           # detached signature
    replay.yaml           # parameters to reproduce
```

Storage backend pluggable: S3 Object Lock (commercial), immudb (high-assurance), filesystem with periodic Merkle anchoring (air-gapped).

## Data flow: a representative engagement step

Operator initiates a recon scan against a scoped subnet. The flow:

1. **Operator → CLI:** `auspex run recon --target 10.10.0.0/24 --engagement eng-2026-0517-acme`
2. **CLI → Control Plane:** `Engagement.RunStep(recon, target=10.10.0.0/24)`
3. **Control Plane → Signet (ADMISSION):**
   - `OOSAddressCheck`: is 10.10.0.0/24 in the engagement scope? → yes
   - `EngagementWindowCheck`: is current time in the test window? → yes
   - `ClassificationGateCheck`: is operator clearance ≥ engagement classification? → yes
   - `RateLimitCheck`: under per-engagement rate budget? → yes
4. **Control Plane → Auspex (Recon agent):** "plan a recon sweep of 10.10.0.0/24"
5. **Auspex (Recon) → Inference (via rigrun → mycelium):** plan generation
6. **Inference response → Signet (INSPECTION):**
   - `PromptInjectionCheck`: any injection in the plan? → no
   - `ScopeDriftCheck`: plan references only in-scope assets? → yes
7. **Auspex (Recon) → Tool Fabric:** `nmap_scan(target=10.10.0.0/24, profile=safe-discovery)`
8. **Tool Fabric → Signet (COMMITMENT):**
   - `ToolCallInspectorCheck`: nmap@safe-discovery is risk tier T1 → autonomous OK
   - `BurnRiskCheck`: SYN scan against this target class → low burn → OK
9. **Tool Fabric:** executes nmap, captures stdout/stderr/exit code
10. **Output → Signet (RECORD):** writes audit row with command hash, output hash
11. **Output → Engagement Memory:** structured findings written to Qdrant + PG
12. **Output → Operator:** real-time stream + final summary

If at step 8 the call were T4+ (e.g., an exploit attempt), the flow halts and emits an HTTP 202 with a commitment URL. The operator approves via WebAuthn-signed receipt; only then does step 9 fire.

## Failure modes and fail-closed behavior

| Failure | Behavior |
|---|---|
| Signet sidecar unreachable | Engagement pauses; no tool calls fire; operator notified |
| Audit chain write fails | Operation aborts; no side effects |
| Inference unavailable | Agent enters degraded mode; can read engagement memory but cannot plan new actions |
| Tool wrapper crashes | Tool marked unavailable; agent re-plans |
| Out-of-scope address detected mid-execution | Engagement auto-pauses; OPSEC agent (Sentinel) raises alarm; operator must explicitly resume |
| Classification drift detected | Stream aborts mid-flight; engagement enters `paused` state |
| EDR detection signal received (via callback or telemetry) | OPSEC raises; engagement enters `paused`; operator decides resume / abort / pivot |

The platform is fail-closed by default. The cost of an unwanted action exceeds the cost of a paused engagement.

## Deployment topologies

### Topology A: Single-host (development, small engagements)

Everything on one box. Postgres, Qdrant, NATS, all agents, mycelium with one worker. Suitable for dev and < 10-asset engagements.

### Topology B: Enclave-deployed (typical federal)

Customer enclave hosts:
- Control plane VM
- Agent orchestrator VM
- Tool fabric VM (with operator tooling)
- mycelium cluster (3–6 GPU workers)
- Storage VM (Postgres + Qdrant + audit storage)

Air-gapped or limited-egress. Updates pulled via approved transfer mechanism.

### Topology C: Federated (multi-team customer)

Central control plane + multiple engagement enclaves. Audit chains aggregate to central. mycelium clusters per enclave.

### Topology D: Tactical edge (eventual)

Auspex on a ruggedized laptop + small mycelium mesh on operator-owned hardware for forward-deployed teams. Same architecture, smaller form factor.

## Implementation language choices

- **Control Plane:** Go (mature gRPC/Postgres/NATS ecosystem, federal-friendly, matches mycelium and rigrun)
- **Agents:** Python (LLM/tool ecosystem; signet is Python; pyproject + uv)
- **CLI:** Go (single binary distribution)
- **TUI:** Rust + ratatui (matches Meridian and Vanguard idiom; good for offline ops)
- **Web Console:** TypeScript + Next.js + shadcn/ui (matches SPIRE, MARLOG, mutawazin pattern)
- **Tool wrappers:** Mixed; many will be Go for performance, some Python where the upstream tool is Python (Impacket, NetExec)

The polyglot is deliberate: each language for its strength. The discipline is gRPC + protobuf at every interface boundary.
