# auspex × Caldera Live Integration — Scoping Document

**Type:** technical scoping for v0.7 live deployment (operator-touch on target selection)
**Status:** draft (Jesse review before scheduling)
**Author:** Praetor, autonomous coder mode
**Date:** 2026-05-18
**Prereq:** PR #124 Caldera-MCP prototype scaffold landed on main

The scaffold ships the architecture (REST client + MCP bridge + bridge daemon + demo stack). This document scopes the work to take that scaffold to a **live purple-team demonstration** — auspex Strategist driving Caldera ATT&CK abilities against a real target, with paired attacker + defender telemetry captured.

The live demo is the federal-sales asset. The scaffold is the technical-credibility asset. Both shipped this cycle; the live demo is the operator-touch work this document plans.

---

## 1. What "live integration" means

End-state: a 15-minute demo a federal CISO or program officer can watch where:

1. auspex `/v1/health` reports `tsa_configured: true` and the Caldera adapter shows healthy in `/v1/health.adapters`.
2. The operator opens an engagement against a target via signed engagement policy.
3. The auspex Strategist proposes ATT&CK techniques to advance the engagement.
4. The Caldera-MCP bridge translates each technique into a Caldera ability dispatch.
5. Sandcat implants on the target execute the abilities.
6. Caldera v5 returns link results; the bridge writes paired `tool_invocation` + `finding_registered` entries to the auspex audit chain.
7. A Velociraptor/Wazuh/EDR agent on the target captures attacker telemetry in parallel.
8. The demo concludes with: `auspex-audit verify <engagement>` returning VALID + a side-by-side diff of attacker chain vs defender telemetry log showing the engagement is auditable from both sides.

The "paired attacker + defender visibility" is what NodeZero / XBOW / Armadin cannot demonstrate. This is the federal-sales close.

---

## 2. Inventory — what we have vs need

| Component | What's shipped (PR #124) | What's needed for live demo |
|---|---|---|
| Architecture diagram + README | ✅ | ✓ |
| Docker compose stack | ✅ (Caldera v5 + bridge + Linux target template) | Validated against a real Caldera v5 install + Sandcat implant deployment |
| Caldera REST client | ✅ (Go, 6 unit tests via httptest) | Integration test against live Caldera v5 |
| MCP bridge translator | ✅ (technique → ability resolution, engagement allowlist) | Live ability-dispatch loop with retry + error handling |
| Bridge daemon | ✅ (scaffold with `--dry-run` mode) | Production SSE-subscribe loop (auspex `/run` events → Caldera dispatches) |
| Velociraptor/EDR integration | ❌ | Velociraptor server deploy + Linux/Windows agent install + log-correlation script |
| Demo bundle generator | ❌ | `cmd/auspex-bundle` extension that pulls in Velociraptor telemetry + writes a `purple-team` bundle |
| Federal-fit operator playbook | ❌ | `docs/CALDERA-INTEGRATION.md` describing deployment, auth, ATT&CK gating |

---

## 3. Target lab options

Three concrete target candidates for the live demo (operator-touch on which to use):

### Option A — Rigrun-local synthetic target (lowest friction)

- **Target:** Ubuntu 22.04 container running on rigrun, dockerized with the compose stack from PR #124.
- **Defender:** Velociraptor server deployed on rigrun; Velociraptor Linux agent on the target container.
- **ATT&CK techniques in scope:** T1018 (Remote System Discovery), T1083 (File Discovery), T1057 (Process Discovery), T1003 (Credential Dumping; restricted via Caldera ability allowlist for the synthetic target).
- **Pro:** Self-contained, reproducible, no external dependencies.
- **Con:** Synthetic. Federal CISO may discount as "not real."
- **Time to demo:** 2-3 days (Velociraptor deploy + bridge SSE loop + audit-chain pairing).

### Option B — GOAD-Light AD range with Velociraptor on the workstations (moderate friction)

- **Target:** The existing GOAD-Light KVM range (kingslanding/winterfell/castelblack) per `memory/reference_goad_substrate_quirks.md`.
- **Defender:** Velociraptor server on rigrun; Velociraptor Windows agents on the three GOAD workstations.
- **ATT&CK techniques in scope:** T1059 (Command and Scripting), T1018, T1135 (Network Share Discovery), T1110 (Brute Force — engagement-policy gated), T1003 (Credential Dumping — engagement-policy gated to specific accounts).
- **Pro:** Realistic Windows AD scenario. The auspex audit chain shows a real domain takeover; the Velociraptor blue side shows the detection coverage.
- **Con:** Larger surface; requires Velociraptor Windows agent deployment via GPO or per-host.
- **Time to demo:** 5-7 days (Velociraptor deploy on Windows + new ATT&CK ability mapping + bridge production loop).

### Option C — A real customer environment (highest friction, highest sales value)

- **Target:** A consenting federal customer's pre-prod lab or a partner's lab (Carahsoft? GuidePoint?).
- **Defender:** Customer's existing EDR (CrowdStrike, Microsoft Defender, Sentinel, etc.).
- **ATT&CK techniques:** Narrow, customer-defined, engagement-policy signed.
- **Pro:** This is THE federal-sales close. Real environment, real detection stack, real procurement signal.
- **Con:** Operator-touch on every step: customer agreement, engagement policy negotiation, scope rules, NDA, etc. Not Praetor-runnable.
- **Time to demo:** 30-60 days assuming customer onboarding (operator-touch).

**Recommendation:** Start with Option A (Rigrun-local) to validate the bridge production loop in 2-3 days. Promote to Option B (GOAD) once the bridge is proven. Option C waits for a real customer conversation; the Option A + B work is what makes that conversation tractable.

---

## 4. Production bridge daemon work (Option A enablement)

The scaffold's `cmd/auspex-caldera-bridge/main.go` exits clean on signal after dry-run validation. Production loop needs:

### 4.1 SSE subscription

```go
// Subscribe to /v1/engagements/{engagementID}/run SSE stream.
// For each event:
//   - kind="plan_proposed" -> log + capture plan_id
//   - kind="executed" with detail mentioning an ATT&CK technique
//     -> resolve technique -> ability_id -> bridge.Dispatch
//   - kind="flag_captured" -> log + write paired
//     audit entry with technique attribution
```

### 4.2 Auspex Strategist ATT&CK mapping

The current Strategist prompt doesn't emit ATT&CK technique IDs natively. Options:

**Option 4.2.A (zero strategist change):** The bridge listens for shell_exec / radare2_exec / etc. tool invocations and maps each to its closest ATT&CK technique heuristically (curl → T1071.001, shell_exec generic → T1059, etc.). Less precise but no Strategist work.

**Option 4.2.B (Strategist prompt extension):** Add a section to the Strategist system prompt instructing the agent to emit `attck_technique` in step Detail alongside the existing rationale. Per-step ATT&CK attribution becomes explicit. ~50 lines of prompt addition; v0.7 work.

**Recommendation:** Start with 4.2.A for the Option A demo (heuristic mapping). v1.1 promotes to 4.2.B once the heuristic catalog is proven.

### 4.3 Result harvesting

```go
// Poll /api/v2/operations/{opID}/links every 5 seconds.
// For each link with non-pending status:
//   - Write tool_invocation audit entry with detail:
//       tool="caldera_ability"
//       ability_id=link.AbilityID
//       attck_technique=resolved.Technique
//       status=link.Status
//       output_b64=link.Output  (Caldera ships base64 + chunked)
//       paw=link.AgentPaw
//   - If output decodes to a flag-shape match, emit
//     finding_registered with kind=ctf_flag and trigger
//     appendFlagCapturedAudit (PR #122 path).
```

### 4.4 Error handling

- Caldera 5xx -> exponential backoff, retry 3 times, then surface to auspex as `step_failed` with reason=`caldera_unreachable`.
- Caldera 4xx (bad API key, ability not found) -> hard-fail the step with reason=`caldera_authorization` / `caldera_ability_unknown`.
- Sandcat agent unreachable / timed out -> Caldera surfaces this in link.Status; bridge translates to `step_failed` with reason=`agent_unreachable`.

### 4.5 Authorization carry-over

The signed auspex engagement policy authorizes the engagement scope; the bridge does NOT relax authorization. Caldera ability dispatches happen ONLY when:
- The engagement policy allows `caldera_ability` as a wrapper kind.
- The MCP bridge's `AbilityAllowlist` (populated from the signed policy at startup) contains the ability_id OR the ATT&CK technique.
- The target host is in the engagement's signed scope (Caldera's group-targeting must align with the auspex scope; the bridge enforces this).

---

## 5. Velociraptor integration (blue-side)

### 5.1 Velociraptor server deploy

- Rigrun-hosted: `docker run -d -p 8000:8000 -p 8001:8001 velocidex/velociraptor server`
- Self-signed cert + admin user provisioning per Velociraptor v0.7 docs.
- API key generated for the auspex-velociraptor-bridge daemon (separate cmd, v0.7 work).

### 5.2 Velociraptor agents

- Linux agent on the synthetic target (Option A) — single config file + service install.
- Windows agents on GOAD workstations (Option B) — GPO push or per-host installer.

### 5.3 Collection artifacts

Velociraptor "artifacts" are YAML-defined collection rules. For the demo:

- `Linux.Network.NetstatEnriched` — outbound connection telemetry (catches Caldera C2 + Sandcat traffic).
- `Linux.System.BashShell` — bash history + executed commands (catches every shell_exec call).
- `Linux.Detection.Yara.Process` — YARA rule matches for known Sandcat patterns.
- `Windows.Sys.Users` + `Windows.Network.Netstat` for the GOAD scenario.

### 5.4 Log correlation script

- `cmd/auspex-purple-bundle/main.go` (new, v0.7) — pulls auspex chain + Velociraptor flow IDs + produces a paired `purple-team-bundle/` directory with:
  - `auspex-chain.jsonl` — the engagement's full chain
  - `velociraptor-flows/` — per-flow JSON exports
  - `correlation.md` — markdown table mapping auspex tool_invocations to corresponding Velociraptor detections (when found)
  - `audit-verify.txt` — `auspex-audit verify` output
  - `MANIFEST.json` — SHA-256 of every artifact + final chain HMAC

This `purple-team-bundle/` is the federal-sales demo artifact.

---

## 6. Timeline

### Option A (Rigrun-local synthetic) — 2-3 days

| Day | Work |
|---|---|
| 1 | Caldera v5 + Sandcat deploy on rigrun via compose; smoke-test REST client against live Caldera |
| 1-2 | Production SSE-subscribe loop in `cmd/auspex-caldera-bridge`; ATT&CK heuristic mapping (4.2.A) |
| 2 | Velociraptor server + Linux agent on synthetic target; pull collection artifacts |
| 2-3 | `cmd/auspex-purple-bundle` writeup; demo dry-run; bundle finalization |
| 3 | Demo recording + bundle committed to `demos/v0.7-caldera-purple/` |

### Option B (GOAD-Light) — promote after Option A — additional 3-4 days

| Day | Work |
|---|---|
| 1 | Velociraptor Windows agent deployment on GOAD VMs |
| 1-2 | ATT&CK ability mapping for Windows AD techniques (T1003, T1110, T1018, T1083, T1135) |
| 2-3 | End-to-end GOAD takeover via Caldera + auspex + Velociraptor; chain + telemetry correlation |
| 3-4 | `demos/v0.7-caldera-purple-goad/` bundle + recording |

### Option C — wait for customer conversation

---

## 7. Federal-sales positioning

When the live demo is in hand, the federal-sales narrative becomes:

> "Watch this 15-minute demo. Same target. Same network. Same detection stack the customer already has. auspex Strategist (open-weights Apache 2.0 abliterated Gemma 4) decides what to do. Caldera (MITRE, the customer already trusts it) executes. Velociraptor (open-source, customer probably has it) detects. auspex audit chain (HMAC + RFC 3161 multi-TSA anchored) records everything attacker-side. The AO can hit Verify and see chain-of-custody from first plan to flag capture. Side-by-side, the SOC can see what they detected. This is the federally-fit, audit-grade, open-weights autonomous red team capability the 9 Jan 2026 DoW memo asks for."

The 15-minute demo asset closes the federal procurement conversation. PR #124 + this scoping doc + the v0.7 live integration work is the bridge.

---

## 8. Operator-touch decisions

Before Praetor starts the v0.7 work, Jesse decides:

1. **Target selection.** Option A (Rigrun synthetic), B (GOAD-Light), or C (customer)?
2. **Velociraptor vs alternate EDR.** Velociraptor is the open-source default; some federal customers run CrowdStrike/Defender/Sentinel. The bridge architecture supports any EDR with a query API; the bundle correlator is EDR-specific.
3. **Live-demo recording publication.** Public on the auspex GitHub release page, or internal-only for federal-sales conversations?
4. **First federal customer to brief.** Carahsoft? GuidePoint? Direct to a service cyber component? See `docs/internal/outreach/approved/channel-carahsoft-guidepoint-2026-05.md`.

---

## 9. Done definition

v0.7 Caldera live integration is DONE when:

- [ ] `cmd/auspex-caldera-bridge` production SSE loop ships.
- [ ] `cmd/auspex-purple-bundle` paired-bundle generator ships.
- [ ] `demos/v0.7-caldera-purple/` (Option A or B) committed with full attacker + defender artifact set.
- [ ] `docs/CALDERA-INTEGRATION.md` operator playbook published.
- [ ] One end-to-end demo recording produced.
- [ ] Demo bundle replay-verifiable: `auspex-audit verify` returns VALID + Velociraptor flow IDs cross-reference cleanly.

When done: v1.0-RC2 is the natural release tag. The next federal-sales conversation has the paired-visibility demo asset in hand.
