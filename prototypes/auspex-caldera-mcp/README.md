# auspex × MITRE Caldera + MCP — Purple-Team Integration Prototype

**Status:** v0.6 Phase 2 prototype (gap #3 of three federal-fit gaps closed in this session).

**Goal:** demonstrate that auspex's Strategist can drive MITRE Caldera's
adversary emulation engine through Caldera's Model Context Protocol
(MCP) plugin, producing paired attacker-side audit chain + defender-side
EDR detection log. This is the purple-team primitive federal CISOs ask
about: "we want the same machine attacking us that we can audit AND
that our blue team can detect."

## Why this matters

The competing autonomous red-team products fall on one side of this fence:

- **NodeZero (Horizon3.ai)** — closed-source pentest scanner. Black-box
  to the customer; the actions taken are not derivable by the defender.
- **XBOW** — vulnerability-scoring autoresponder, no execution layer the
  defender can correlate against.
- **Armadin (IQT-backed, stealth)** — unknown integration shape.

auspex is the only stack where:
1. Every attacker action is HMAC-chained + RFC 3161 timestamped (gap #2 PR #123).
2. Every flag capture is hoisted to a first-class chain event (gap #1 PR #122).
3. The same execution layer can be driven via MITRE's emulation primitives,
   producing CALDERA-shape ATT&CK telemetry the defender's existing
   stack already knows how to ingest (this prototype).

For federal sales: the customer already has Caldera in-house. We integrate,
they keep their existing detection investments, and they pick up a
strategist that thinks across many runs.

## Architecture

```
+----------------------+         +---------------------+        +------------------+
|  auspex Strategist   |  MCP    |   Caldera MCP       |  REST  |   MITRE Caldera  |
|  (planner + verifier)|<------->|   plugin / bridge   |<------>|   v5 (adversary  |
|                      | tools   |   (this prototype)  | /api/  |    emulation)    |
+----------------------+         +---------------------+        +------------------+
         |                                                              |
         |                                                              v
         |                                                  +------------------+
         |   HMAC-chained audit                            |  Caldera agents  |
         |   + RFC 3161 anchored                           |  (Sandcat impl-  |
         v                                                  |  ants on target) |
+----------------------+                                    +------------------+
|  auspex Audit Chain  |
|  + Flag Captured     |
|  + Tool Invocation   |
+----------------------+
         |
         | replay/audit
         v
+----------------------+
|  auspex-audit verify |
|  + replay manifest   |
+----------------------+
```

## What this prototype ships

| Component | Path | Purpose |
|-----------|------|---------|
| Compose stack | `docker-compose.yml` | Caldera v5 + MCP plugin + auspex bridge container |
| REST client | `../../internal/integrations/caldera/client.go` | Go client for Caldera /api/v2 (operations, abilities, agents) |
| MCP adapter | `../../internal/integrations/caldera/mcp.go` | Bridges auspex tool calls -> Caldera ability dispatch |
| Bridge daemon | `../../cmd/auspex-caldera-bridge/main.go` | Long-running process: subscribes to auspex /run SSE, forwards to Caldera, writes paired audit |
| Demo driver | `demo/run.sh` | End-to-end engagement: provision Caldera agent on target, dispatch adversary, capture flag, verify chain |
| Makefile | `Makefile` | up / down / demo / clean targets |

## Demo flow

1. `make up` brings Caldera v5 + MCP plugin + a Linux target container.
2. `make deploy-agent` deploys a Sandcat implant on the target.
3. `make demo` runs an engagement-scoped goal through auspex; the bridge
   translates Strategist tool calls into Caldera ability dispatches.
4. Parallel: a Velociraptor agent on the target captures the defender-side
   telemetry, written to `demo/blue-side/`.
5. `make verify` runs `auspex-audit verify` on the engagement chain AND
   diffs against the Velociraptor log to show paired attacker + defender
   visibility.

## Status of this prototype

- [x] README + architecture diagram
- [x] Caldera REST client scaffold (`internal/integrations/caldera/client.go`)
- [x] MCP adapter scaffold (`internal/integrations/caldera/mcp.go`)
- [x] Bridge daemon scaffold (`cmd/auspex-caldera-bridge/main.go`)
- [x] Docker compose stack template (`docker-compose.yml`)
- [x] Demo driver template (`demo/run.sh`)
- [x] Makefile (`Makefile`)
- [x] Unit tests on the REST client (`internal/integrations/caldera/client_test.go`)
- [ ] End-to-end live run against a deployed Caldera v5 (operator-touch:
      requires Caldera server install + Sandcat implant deployment on a
      consenting target)
- [ ] Velociraptor blue-side integration (queued for v0.7 purple-team
      deliverable; this prototype lays the attacker-side groundwork)

## License

Caldera v5 is Apache 2.0 (github.com/mitre/caldera). The MCP protocol
spec is open-source from Anthropic (modelcontextprotocol.io). This
prototype is Apache 2.0 (auspex license). No frontier-API dependency:
every code path here uses the same abliterated Gemma 4 31B Dense as
the rest of auspex.

## Federal compliance

The Caldera-MCP integration shape preserves every existing auspex
substrate primitive:
- Engagement policy still signed.
- Gate still authorizes every tool call.
- Audit chain still HMAC-anchored + RFC 3161 stamped.
- Wrapper-level allowlists still enforce on the auspex side; Caldera
  abilities are dispatched as a single Wrapper kind (`caldera_ability`)
  that the gate authorizes per-engagement.

This is the safe path for federal-sales conversations: "we use the
emulation engine your blue team already trusts (Caldera) AND we add
the cryptographic audit + autonomous strategy your AO cares about."
