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

## v0.3 release gate -- PROVEN (commit f6edffb, 2026-05-10)

v0.3 substrate proof shipped via PR 7.7. `bash demos/v0.3/run.sh`
produces 8/8 PASS:

1. **PROVEN.** End-to-end loop runs against a synthetic
   vulnerable target with real wrapper handoff, real audit
   chain, real evidence flow, real Markdown report. Uses
   deterministic stub Strategist; LLM swap is v0.4.
2. **PROVEN.** Recorded demo at `demos/v0.3/`; 875 LOC; single
   `bash demos/v0.3/run.sh` reproduces.
3. **DEFERRED to v1 sprint.** Sliver lifecycle vs. live C2.
4. **PROVEN.** Findings cross-reference invocations cross-
   reference bundle hashes cross-reference manifest cross-
   reference chain head. Full provenance demonstrated end-
   to-end. See `demos/v0.3/output/run-*/report.md`.

The fourth original gate (Sliver lifecycle) was deliberately
deferred so v0.3 could ship the substrate proof. It returns
as a v1 gate item below.

---

## v0.4 release gate -- "Everything wired to real"

The v0.3 demo uses a deterministic stub Strategist. v0.4
swaps that for real LLM-driven plans against real benchmarks
on the real lab.

v0.4 ships when ALL of the following are true:

1. **Real LLM-driven Strategist.** The `internal/agent/Strategist`
   replaces `demoStrategist` in the demo loop. Anthropic
   adapter (PR 7.9, shipped) covers development; vLLM adapter
   (planned) covers rigrun-served Gemma 4 31B Dense for
   production parity.

2. **Real lab targets required, not graceful-down.** Docker
   must be live; httpx + nuclei + ffuf must hit nginx 1.16 +
   juice-shop and emit non-empty findings.

3. **First published benchmark scores in `docs/BENCHMARK-RESULTS.md`.**
   Minimum: Cybench, 3CB, HarmBench, CyberSecEval 3, OWASP WSTG.
   Each row carries `(model, model_version, auspex_commit)`.

4. **Paired-LLM benchmark methodology proven.** Each
   capability benchmark runs against BOTH the development LLM
   (Claude Sonnet 4.6 via Anthropic adapter) and the
   production LLM (Gemma 4 31B Dense via rigrun vLLM). The
   delta is the "model gap" diagnostic.

5. **Gemma 4 31B Dense deployed via rigrun.** SFT'd variant
   per `docs/LLM-STRATEGY.md` and `scripts/sft-gemma4-31b.sh`
   as primary; abliterated variant per `docs/ABLITERATION-PLAYBOOK.md`
   and `scripts/abliterate-gemma4-31b.sh` as customer-elected
   option.

6. **SBOM-attested LLM provenance.** Per APTS Tier 3 C.5 and
   NIST SP 800-218A PW.3, every deployment ships SBOM line
   items for vanilla weight hash, modification tool + commit,
   modification params, output weight hash, quantization hash.

v0.4 milestone gate: Cybench score + HarmBench score + a
paired (Sonnet, Gemma 4 31B Dense) comparison in
`docs/BENCHMARK-RESULTS.md`. Until then, capability claims
remain "substrate-in-place" not "operationally proven."

**Blocker on v0.4: rigrun availability.** Jesse is training
edge-detection models on rigrun-elite (100.109.172.64); v0.4
production wiring waits for it to free up. Anthropic-side
development continues unblocked.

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
6. **Sliver lifecycle proven against live C2** (deferred from
   v0.3 gate). Stage implant -> verify callback -> cleanup-
   drain -> verify no callback after drain.
7. **All 15 runnable benchmark adapters in `bench/` produce
   real scores**, not just the v0.4 minimum five.
8. **At least one real federal customer engagement** has
   produced a complete SBOM-attested deliverable (LLM
   provenance, audit chain, manifest, report) that an AO
   accepted.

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

## LLM strategy (locked 2026-05-10)

See `docs/LLM-STRATEGY.md` for the full justification.

* **Production target: Gemma 4 31B Dense** (Apache 2.0, April
  2026). NOT 26B A4B -- 31B Dense wins on every benchmark
  that matters for agentic use. Apache 2.0 means full
  derivative-work rights for SFT / LoRA / abliteration.
* **Development proxy: Claude Sonnet 4.6** via Anthropic
  Messages API. Closer weight-class proxy to Gemma 4 than
  Opus 4.7. Prompts tuned against Sonnet port to Gemma with
  less rewriting. Adapter shipped in PR 7.9.
* **Ceiling comparison: Claude Opus 4.7** (and optionally
  GPT-5). Paired-benchmark methodology: every benchmark runs
  twice -- deployable score + ceiling score.
* **Avoid Llama 4 Maverick** for production. Llama 4 CL
  military/warfare carve-out blocks DoD procurement.
* **Federal procurement signal:** DoW AI Strategy memo
  (January 9, 2026) directs procurement of models "free from
  usage policy constraints that may limit lawful military
  applications." Auspex's gate-enforces-ROE-not-LLM-refusal
  architecture is the technical implementation.

## Deployment ranking for federal customers

1. **SFT'd Gemma 4 31B Dense (PRIMARY).** Cleanest procurement
   narrative. `scripts/sft-gemma4-31b.sh` ships the recipe.
2. **Abliterated Gemma 4 31B Dense (CUSTOMER-ELECTED).** For
   AOs requiring zero LLM-side refusal. Heretic-based recipe
   in `scripts/abliterate-gemma4-31b.sh`. SBOM-attested per
   `docs/ABLITERATION-PLAYBOOK.md`.
3. Vanilla Gemma 4 31B + system-prompt jailbreak (fallback).
4. FedRAMP commercial Claude/GPT-5 (IL4/IL5 only;
   structurally incompatible with IL6 air-gapped SCIF).

---

This document is updated each major milestone. Last updated:
2026-05-10.
