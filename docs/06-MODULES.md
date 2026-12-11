# 06 — Modules

> Domain-specific module breakdown. Each module is a coherent set of capabilities exposed to one or more agents.

## Module catalog

| Module | Owners | Tier coverage | Notes |
|---|---|---|---|
| `recon-passive` | Auspex | T0 | DNS, CT, OSINT |
| `recon-active` | Auspex | T1–T2 | nmap, masscan, banner, dir bust |
| `vuln-id` | Hephaestus | T0–T3 | CVE matching, nuclei, EPSS |
| `web-app` | Mercury | T0–T4 | OWASP, API fuzz, auth flows |
| `web-api` | Mercury | T0–T4 | REST/GraphQL/gRPC, schema-aware |
| `ad-enum` | Hekate | T0–T2 | LDAP, BloodHound collection |
| `ad-attack` | Hekate | T3–T5 | Kerberos, ACL, ADCS, RBCD |
| `cred-store` | Hekate / Charon | n/a | Engagement-scoped credential vault |
| `c2-orch` | Charon | T5–T6 | Sliver/Mythic/Havoc orchestration |
| `post-ex` | Charon | T5–T6 | Lateral move, privesc, dump |
| `cleanup` | Charon | RECORD | Verifies engagement-end state |
| `report` | Scribe | RECORD | Findings, evidence, deliverables |
| `opsec` | Sentinel | n/a | Burn, drift, consistency advisories |
| `kb` | All | n/a | Knowledge fabric (see [07](07-KNOWLEDGE-FABRIC.md)) |
| `evidence` | All | RECORD | Tamper-evident evidence storage |

Each module is independently versioned, has its own gRPC interface, and has its own MCP server (see [08-TOOL-FABRIC.md](08-TOOL-FABRIC.md)).

## `recon-passive`

**Purpose.** Build attack surface model without touching the target.

**Capabilities.**

- DNS enumeration: A/AAAA/CNAME/MX/TXT/NS/SOA, recursive subdomain discovery
- Certificate transparency log mining (crt.sh, censys CT)
- Passive DNS (third-party APIs: VirusTotal, SecurityTrails, etc.)
- Search engine recon (Google dorks via official API only — no scraping)
- Public code search (GitHub, GitLab, Sourcegraph)
- Public document recon (pastebin, S3 bucket discovery via public-only)
- ASN mapping (BGP route lookups)
- WHOIS / RDAP

**Tools wrapped.** `amass passive`, `subfinder`, `assetfinder`, `theHarvester`, custom DNS resolver wrapper, official-API-only OSINT clients.

**Outputs.** Asset inventory (domains, subdomains, IPs from passive sources, employees from public sources, technology fingerprints from public sources).

**Engagement memory writes.** All passive findings annotated with source and confidence. Cross-engagement-shareable when authorized.

**Signet stage interactions.**
- ADMISSION: `OOSAddressCheck` ensures discovered addresses are filtered to in-scope before being written to engagement memory.
- INSPECTION: scope-drift on agent reasoning that follows discovered links.

## `recon-active`

**Purpose.** Confirm and enrich the attack surface with live probes.

**Capabilities.**

- Port scanning (nmap with safe profiles by default; aggressive profiles by HITL only)
- Service version probes (banner grab, TLS handshake fingerprinting)
- HTTP layer enumeration (httpx, eyewitness/gowitness for screenshots)
- Directory/file fuzzing (ffuf, gobuster) with engagement-bound wordlists
- Web tech fingerprinting (wappalyzer-equivalent, custom detectors)
- TLS analysis (testssl, custom checks)

**Tools wrapped.** `nmap`, `masscan`, `httpx`, `ffuf`, `gobuster`, `whatweb`, `wafw00f`, `testssl`, `gowitness`, `eyewitness`.

**Risk-tier assignments.**

- T1: SYN scan against single host, common-ports profile
- T1: HTTP banner grab, TLS handshake
- T2: Full port scan, OS fingerprinting, version probe
- T2: Directory brute force (rate-limited)
- T2 → escalate: aggressive timing (`-T4`+), large wordlists

**OPSEC note.** Burn risk depends heavily on params. `nmap -T4 -A` against a modern XDR is loud; `nmap -sS -T2 -p 80,443` is quiet. `BurnRiskCheck` config table encodes these tradeoffs.

## `vuln-id`

**Purpose.** Identify likely vulnerabilities given the attack surface.

**Capabilities.**

- CVE matching by service version (NVD with strict CPE matching)
- KEV cross-reference (CISA Known Exploited Vulnerabilities catalog)
- EPSS scoring (probability of exploitation in next 30 days)
- Custom vulnerability check execution (nuclei templates, custom checks)
- Vendor advisory mining (Microsoft MSRC, Cisco PSIRT, etc.)
- ExploitDB cross-reference (exploit availability)

**Tools wrapped.** `nuclei`, `searchsploit`, custom CVE matcher, vulners API, NVD API.

**Risk-tier assignments.**

- T3: nuclei (severity ≤ medium)
- T3: nuclei (severity = high) → escalate to HITL
- T3: nuclei custom templates flagged "exploit attempt" → escalate to T4 (Mercury/Hekate)

**Output structure.**

```yaml
finding:
  id: fnd-2026-0517-acme-042
  type: cve_match
  cve: CVE-2024-12345
  cvss: 9.8
  epss: 0.94
  kev_listed: true
  asset: 198.51.100.42:443
  service: nginx 1.18.0
  evidence:
    banner: "Server: nginx/1.18.0"
    version_source: "TLS handshake + HTTP response"
    confidence: high
  exploitability:
    public_exploit: true
    exploit_db_id: 51234
    weaponized: true   # known to be in active exploitation per KEV
  recommendation:
    priority: P1   # CVSS × EPSS × KEV × exploit_availability
    workaround: "..."
    permanent_fix: "Upgrade to nginx ≥ 1.25.4"
```

## `web-app` and `web-api`

**Purpose.** Web application and API testing.

**`web-app` capabilities.**

- Authentication flow analysis (OAuth, OIDC, SAML, classic session, API key)
- Session management testing (cookie attributes, fixation, hijack vectors)
- Authorization testing (IDOR, BOLA, vertical/horizontal privesc)
- Input validation (XSS, SQLi, SSRF, XXE, command inj, path traversal, LDAP inj)
- Business logic flaws (race conditions, state machine bypass, workflow skip)
- File upload analysis (extension bypass, content-type spoof, polyglot)
- Cryptographic primitive misuse
- DOM XSS / postMessage abuse
- CSP / SRI / CORS analysis
- HTTP request smuggling (with ROE explicit lift)

**`web-api` capabilities.**

- OpenAPI/Swagger ingestion + endpoint enumeration
- GraphQL introspection + endpoint enumeration
- gRPC reflection (where exposed)
- Schema-aware fuzzing (boundary values, type confusion, enum bypass)
- Rate-limit / quota analysis
- Authentication scheme analysis per endpoint
- Cross-endpoint state attack chains

**Tools wrapped.** Burp Suite Professional (REST API integration), zap baseline, sqlmap, custom GraphQL fuzzer, custom REST fuzzer (schema-driven).

**Risk-tier mapping.**

- T2: Endpoint enumeration, schema introspection, parameter discovery
- T3: Read-only payload testing (info disclosure, error-based detection)
- T4: Auth bypass attempts, IDOR/BOLA validation (read-only confirmation)
- T5: Write/delete operations (HITL+dual-control)

**Burp Pro dependency.** Auspex assumes Burp Suite Pro is licensed and available in customer environments. The `web-app` module's MCP server wraps Burp's REST API. Without Burp Pro, `web-app` falls back to ZAP baseline + custom fuzzers (less capable). For commercial customers, we recommend bundling Burp Pro licenses; for federal customers, Burp Pro typically already exists in the toolchain.

## `ad-enum` and `ad-attack`

**Purpose.** Active Directory enumeration, attack-path discovery, and exploitation.

**`ad-enum` capabilities.**

- LDAP enumeration (users, groups, computers, OUs, GPOs, ACLs)
- BloodHound CE collection via SharpHound (and BloodHound.py for Linux operators)
- ADCS enumeration (Certify-equivalent, certipy)
- DNS-Active Directory enumeration (zone transfers, dynamic update probing)
- Computer/share enumeration (NetExec smb)
- GPO analysis (gpoddity, custom GPO parser)

**`ad-attack` capabilities.**

- Kerberoast (GetUserSPNs)
- AS-REP roast (GetNPUsers)
- Password spray (with engagement-explicit lockout-aware throttling)
- ACL abuse chains (BloodHound query → exploit)
- Unconstrained delegation, RBCD, constrained delegation
- ADCS attacks (ESC1–ESC11)
- DCSync (with explicit T6 escalation)
- DPAPI extraction
- Certificate-based persistence

**Tools wrapped.** `bloodhound-ce`, `sharphound`, `bloodhound.py`, `netexec`, `impacket-suite`, `certipy`, `rubeus` (via wrapped collection), custom Cypher query library.

**State management.** Hekate maintains a per-engagement BloodHound database. Every collection update pushes to the graph. Attack-path queries are pre-defined Cypher templates plus on-the-fly generation by the agent. The graph is the source of truth for AD state during the engagement.

**Risk-tier mapping.**

- T1–T2: LDAP enumeration, BloodHound collection
- T3: ADCS enumeration, GPO analysis
- T4: Kerberoast, AS-REP roast (no auth attempt — request only)
- T4: Password spray with strict lockout-aware throttle
- T5: ACL abuse chain validation
- T5: ADCS exploitation (with HITL+dual-control for ESC1/ESC8)
- T6: DCSync, DPAPI extraction, certificate persistence (HITL+dual-control + engagement-explicit permission)

## `cred-store`

**Purpose.** Engagement-scoped credential vault.

**Capabilities.**

- Stores credentials harvested or issued during the engagement
- Per-credential lineage (where it came from, when, with what tool)
- Per-credential risk classification (cleartext password, NTLM hash, kerberos ticket, certificate)
- TTL enforcement (credentials expire at engagement close)
- Cross-engagement isolation (HMAC-keyed per engagement)
- Operator-only direct access (agents request use; vault returns scoped handle, not raw credential)

**Why this is a separate module.** Credentials are the highest-leverage artifacts in an offensive engagement. Concentrating them behind a strict interface limits accidental reuse or cross-contamination.

**Storage backend.** HashiCorp Vault (commercial), or auspex's lightweight built-in (federal/air-gapped) backed by SQLite with HSM-backed master key.

**Operations.**

```
cred_store.issue(engagement_id, type, value, lineage) -> handle
cred_store.use(handle, tool_id) -> scoped_use_token  # signet-gated
cred_store.expire(engagement_id)                     # called at engagement close
cred_store.audit(engagement_id) -> [credential_history]
```

Agents never see raw credentials. They request a scoped handle that the tool wrapper resolves at execution time. Credential leakage in agent stream output triggers `RegexOutputCheck` redaction.

## `c2-orch`

**Purpose.** Orchestrate operator-owned C2 infrastructure during an engagement. **We do not ship a C2.** We integrate with the operator's existing Sliver / Mythic / Havoc deployment.

**Why.** Shipping a C2 means perpetual EDR cat-and-mouse and signature ownership. Not our business. Operators have C2s; we orchestrate.

**Capabilities.**

- Implant lifecycle (deploy, task, retrieve output, retire)
- Task scheduling (jitter, sleep, working hours)
- Implant health (last-checkin, evidence-of-detection signals)
- Per-engagement implant isolation
- Engagement-end cleanup verification

**Integration shape.** auspex's `c2-orch` module is an MCP server that speaks the operator's C2 admin API (Sliver gRPC, Mythic REST, Havoc HTTP). The operator configures auspex with C2 credentials at engagement start; auspex stores them in `cred-store`.

**Risk-tier mapping.** All `c2-orch` operations are T5+ by default. T6 for tasking that involves new credential collection or persistence.

**OPSEC dependency.** Sentinel reviews every C2 task pre-execution. BurnRiskCheck is most aggressive in this module.

## `cleanup`

**Purpose.** Verify engagement-end state matches engagement-start state.

**Capabilities.**

- Implant retirement verification
- Account/credential cleanup verification (created accounts removed, harvested creds purged)
- Persistence cleanup (registry keys, scheduled tasks, services, GPO mods, certificates)
- Network artifact cleanup (proxy chains, VPN sessions)
- Customer-side artifact cleanup (auspex-deposited test files, log markers)

**Cleanup gate.** Engagement cannot transition to `closed` state without a `cleanup_verification` record signed by the operator. This is a state machine constraint, enforced architecturally.

## `report`

**Purpose.** Produce customer deliverables.

See [09-REPORTING-AND-EVIDENCE.md](09-REPORTING-AND-EVIDENCE.md) for full detail.

## `opsec`

**Purpose.** Adversarial review of engagement actions and consistency.

**Capabilities.**

- Burn-risk evaluation per tool call (BurnRiskCheck integration)
- Drift detection across agent reasoning chains
- Engagement-wide consistency checking (conflicting findings flagged)
- EDR-class profile maintenance (lookup tables for known tooling × EDR matrix)
- Customer-side observable estimation (what would the customer's blue team see?)

**Outputs.** Advisories that gate execution decisions and that surface in the operator UI as a side panel.

## `kb`

See [07-KNOWLEDGE-FABRIC.md](07-KNOWLEDGE-FABRIC.md).

## `evidence`

See [09-REPORTING-AND-EVIDENCE.md](09-REPORTING-AND-EVIDENCE.md).

## Module dependency graph

```
recon-passive ──┐
recon-active  ──┴──> vuln-id ──┬──> web-app ────┐
                               ├──> web-api ────┤
                               └──> ad-enum ──> ad-attack ──┐
                                                            ├──> c2-orch ──> post-ex ──> cleanup ──> report
                                              cred-store ───┘
                                              
opsec  ─────────────  cross-cuts every module above
kb     ─────────────  cross-cuts every module above
evidence ───────────  cross-cuts every module above
```

## Module versioning

Each module ships independent semver. Modules speak protobuf to the orchestrator and MCP to agents. Compatibility is governed by protobuf schema versions and MCP capability negotiation. The control plane refuses to start an engagement if any required module version is below the minimum the engagement policy expects.

## What we are explicitly not building

- **Custom exploits.** We orchestrate known exploits via wrapped tools. Novel exploit research is a separate (and valuable) discipline; not auspex's wedge.
- **Custom implants.** As stated in `c2-orch`, operators bring their own C2.
- **Endpoint detection bypass research.** Sentinel reads existing burn-risk tables; it does not invent evasion. Evasion research is operator territory.
- **Social engineering.** Always out of scope per default ROE; humans are not in our scope.
- **Physical assessments.** Same.
- **Wireless / RF.** Out of scope for v1; possible v2 module if customer demand justifies.

## Open questions

- **MCP vs custom protocol for module-agent comms.** MCP is becoming the standard but maturity varies. Recommendation: MCP with auspex-specific extensions documented as a candidate spec; revisit at v2.
- **Per-tier wrappers vs per-tool wrappers.** Should `nmap_safe`, `nmap_aggressive`, etc. be separate MCP tools, or should `nmap` be one tool with risk-tier inferred from params? Recommendation: separate tools per tier. Forces explicit choice; simpler audit.
