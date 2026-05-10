# Strategic roadmap

This is the honest version. It's a co-founder document, not a
sales sheet. Where things are working, it says so. Where the
demo is broken, it says so. Where claims are aspirational, they
are clearly marked **planned** vs **shipped**.

---

## v0.2 (current snapshot)

The architectural substrate is shipped:

* 13 standard gate checks, signed-policy verification at gate
  load, signed-policy linter
* Per-engagement HMAC-SHA-256 audit chains, RFC 3161 timestamp
  anchoring, AES-256-GCM evidence at rest
* 5 amendment shapes with Ed25519 receipt chain (cryptographically
  re-verified at gate load via PR 6.5)
* 10 wrappers (synthetic_recon, tcp_portscan, nmap, httpx, masscan,
  subfinder, gowitness, nuclei, ffuf, sliver) under common signing
  + sandbox + audit envelope
* Strategist / Auspex Runner / Mercury agent shells wired against
  rigrun classification-aware LLM routing
* Evidence-class taxonomy on findings (PR 6.8)
* Replay-manifest substrate (PR 6.10)
* OWASP APTS Tier 2 conformance evidence (PR 6.9)
* Federal threat model + NIST 800-53 mapping + HSM-integration
  design doc

**The gate works. The audit chain works. The wrappers work
individually. The signing and verification all work.**

---

## What is NOT working: the end-to-end loop

This is the honest part. The demo loop -- *"point auspex at a
target, watch it find a vulnerability, watch it report it, all
under signet supervision"* -- has gaps. Naming them openly:

1. **No real-LLM integration test.** Strategist plans against a
   mock LLM in every test path. We have not run a planning step
   through a real rigrun-served Llama-4 / Maverick / Nomic stack
   end-to-end.
2. **No wrapper-to-wrapper handoff.** Each wrapper produces
   findings; nothing automatically routes "httpx found nginx 1.18
   -> run nuclei nginx-1.18 templates" into a follow-up Strategist
   plan. The re-plan path exists in code (`internal/agent/loop.go`)
   but is not exercised by any integration test against real
   findings.
3. **No real-target demo.** No synthetic vulnerable target lab,
   no recorded engagement run, no "here's the manifest, here's
   the report, here's the audit chain that proves it" artifact.
4. **Sliver lifecycle untested against real C2.** The sliver
   wrapper exists; the staging -> callback verification ->
   cleanup-drain cycle has never been run against a live Sliver
   server. Cleanup verifier (`internal/cleanup/verify_sliver.go`)
   is structurally complete and unit tested but the end-to-end
   flow is not proven.

These four gaps are the **v0.3 milestone** -- the end-to-end loop
sprint queued as PR 7.x. Until then, every claim about auspex's
operational capability has the qualifier *"the substrate is in
place; the loop is the next deliverable."*

This is fine. Standing up federal-fit substrate first and then
demonstrating it is the right order; the substrate is the long
pole. But we don't sell the loop until it runs.

---

## Strategic items (12-item brainstorm tracking)

### Tier 1 (federal AO differentiators -- ship by v0.3)

| Item | Title | Status | Where |
|---|---|---|---|
| A | OWASP APTS Tier 2 conformance | shipped | PR 6.9, `docs/OWASP-APTS-MAPPING.md` |
| B | Evidence-class taxonomy on findings | shipped | PR 6.8, `internal/wrapper/types.go` |
| C | Deterministic exploit replay | scaffolded | PR 6.10, `internal/replay/`, `docs/REPLAY-MANIFEST.md`. Re-execution harness deferred to v1. |

### Tier 2 (commercial moat -- v0.3 -> v1)

| Item | Title | Status | Where |
|---|---|---|---|
| D | AI-agent red team pivot (test agents under our gate) | planned | PR 7.x scope; needs e2e loop first to be credible |
| E | cATO continuous-evidence engine | planned | builds on RFC 3161 + scheduled-anchor v1 deliverable |
| F | Cyber insurance attestation product | planned | downstream of D + replay manifest re-execution |

### Tier 3 (federal trust escalation -- v1)

| Item | Title | Status | Where |
|---|---|---|---|
| G | Open-spec signet protocol | planned | `docs/SIGNET-SPEC.md` to author once v1 surfaces stabilize |
| H | TPM/TEE attestation of gate binary | planned | needs cgo path, hardware build target. Tracked PR 6.13. |
| I | IL5/IL6 SCIF deployment shape | planned | depends on HSM-INTEGRATION shipping (v1) |

### Tier 4 (research/optionality -- post-v1)

| Item | Title | Status | Where |
|---|---|---|---|
| J | Federated learning over audit chains | research | tracked PR 6.14 (deferred). Privacy-preserving cross-engagement signal. |
| K | Blue-team companion (Sigma/YARA from auspex evidence) | planned | tracked PR 6.15 (deferred until e2e proves out). High-leverage downstream play. |
| L | Training-data product (cleared red-team data) | planned | tracked PR 6.16. Depends on real engagements producing data first -- only credible after v0.3. |

---

## v0.3 release gate

v0.3 ships when ALL of the following are true:

1. End-to-end loop runs against a synthetic vulnerable target
   under signet supervision, with real rigrun LLM, real wrapper
   handoff, real audit chain, real evidence bundles, real signed
   report, real replay manifest.
2. The complete run is recorded as a deterministic demo (script
   + recording + artifacts checked into `demos/v0.3/`).
3. Sliver lifecycle (stage -> callback -> cleanup-drain) proven
   against a live Sliver C2 in a controlled lab.
4. Mercury produces a report whose findings cross-reference back
   to invocations whose bundle hashes match the manifest whose
   chain head verifies. The full provenance chain demonstrably
   works.

Until these four are done, claims about Tier 2 / Tier 3 / Tier 4
items are "substrate in place" and not "operationally proven."

---

## v1 release gate

v1 ships when:

1. Hardware-attested keys (HSM + TPM) shipped per
   `docs/HSM-INTEGRATION.md`.
2. Continuous-integrity daemon (scheduled chain re-verification +
   scheduled RFC 3161 anchoring).
3. Multi-agent delegation accountability extended to nested
   agents (APTS C.3.1-C.3.3).
4. Replay manifest re-execution harness (not just structural
   verification).
5. AO walk-through completes successfully on at least one real
   federal engagement.

---

## What this roadmap deliberately excludes

* Multi-tenant SaaS deployment of auspex itself. Federal
  customers run signet on their own hardware. There is no
  hosted-auspex product roadmap.
* GUI / web console beyond the operator-facing `internal/control/ui`
  HTML pages already shipped. Auspex is a CLI + audit + report
  tool. Operator UX gets enough polish to be usable; not an
  enterprise console.
* Anything not contributing to the four v0.3 gates or the five
  v1 gates. Discipline matters more than feature breadth.

---

## How this roadmap stays honest

* Every Tier 1-4 item maps to a tracked PR or to a deferred
  status with reason.
* Every "planned" claim becomes "shipped" only when the file is
  on `main` and tests pass.
* The "What is NOT working" section is a permanent fixture of
  this doc; an item leaves it only when it is genuinely
  end-to-end demonstrable. New gaps that surface land here
  immediately.

This document is updated each major milestone. Last updated:
2026-05-09.
