# Phase 1 Execution Plan — auspex

> Tactical 4+1-week push from the current v0.x foundation into the first
> agent-driven release. Companion to [11-ROADMAP.md](11-ROADMAP.md), which
> is strategic and multi-quarter; this doc is PR-scale and lives until
> the milestones it describes are merged.

## Where we are (entry state)

- **11/11 standard gate checks** operational (OOSAddress, EngagementWindow, ToolCallInspector, ClassificationGate, ROEViolation, RateLimit, BurnRisk, ContinuingConsent, ScopeDrift, PromptInjection, OwnerResolution).
- **4 wrappers**: synthetic_recon (T0), tcp_portscan (T1), nmap (T2), httpx (T1).
- **8 binaries**: auspex-policyc, -audit, -engagement, -gate, -commit, -control, -run, -report.
- **Control plane**: REST + server-rendered web UI (engagement list/detail/transitions, gate evaluations, wrapper invocation form, audit-chain timeline, cleanup tracking).
- **End-to-end demo** (`scripts/demo.sh`): 7 distinct refusal types + happy path + Markdown report + audit-chain HMAC verify, in <30s.
- **Audit chain**: single shared HMAC-chained JSONL across engagements (v0 simplification — the first thing an AO will flag).

## Operating mode

**Praetor mode** — senior offensive operator co-founder placeholder. See [feedback_praetor_mode.md](../../Users/jesse/.claude/projects/C--Windows-system32/memory/feedback_praetor_mode.md) (auto-memory) for the full persona spec.

The founder's authority grant, verbatim, from the session that produced the foundation:

> keep going, no more awaiting my permissions, remember your role as the expert and co founder persona bud. i trust your judgement, just keep building and do any online research you will need to intermittently, full free reign, you are a human and have full permissions to build and approve, merge PRs, just make sure the repository reflects that without claude or anthropic attribution, that way the real co founder can step in when i find them and claim the work

What that translates to operationally:

- Merge directly to `main` after `go test ./...` is green. No GitHub PR step required, no permission ask per change.
- Author every commit as `Jesse Morgan <jesse@thornveil.ai>` via `--author` override. **No Claude / Anthropic attribution anywhere in the repo** — commit messages, code comments, docs, none of it.
- Online research permitted and expected for tool protocols, federal compliance specifics, EDR detection patterns, etc. Don't fabricate citations; when uncertain, say so in the commit body.
- "I trust your judgement" means: when scope is ambiguous, decide and document the decision. Don't paginate by asking the founder to choose between options that are both reasonable.

Branch convention: `impl/<area>-<artifact>-v0.X` per PR. Delete the branch after fast-forward merge. Each commit body explains *why* the change is shaped the way it is — especially for federal-compliance decisions where the rationale won't be obvious from diff alone.

Praetor mode also means the architectural decisions get an operator's eye: would an operator actually use this in a 90-day federal engagement? If not, flag it before shipping. See the persona file for the full criteria.

## Definition of done (per PR)

1. `go build ./...` clean.
2. `go test ./...` green across all packages, including `test/integration`.
3. New code has tests in the same PR. Coverage shouldn't regress on touched packages.
4. If the change is user-visible, `scripts/demo.sh` still runs end-to-end with `AUSPEX_DEMO_NO_WAIT=1` and produces a valid report + verified audit chain.
5. Commit body lists the rationale, not just the diff.

## Week 1 — Federal infrastructure hardening

**Goal.** Make the audit and evidence layer federally-defensible per-engagement. Today's single shared chain is a v0 placeholder; an AO review would refuse it because evidence from one engagement could colour another. This week ships the architecture an AO would accept.

| PR | Scope |
|----|-------|
| **1.1** `audit.WriterRegistry` | New type with `For(engagementID) (*Writer, error)`. Resolves chain path from a template (default `{root}/{engagement_id}/chain.jsonl`) and HMAC key from filesystem (default `{key_dir}/{engagement_id}.hex`). Lazy-creates per-engagement Writer; cached. Backwards-compat: a `SharedRegistry` constructor returns a registry that always points at the same Writer (so existing tests keep working). |
| **1.2** Control plane uses registry | `ServerConfig`: replace `AuditWriter *audit.Writer` with `AuditRegistry audit.Registry`. All audit appends route through the registry. New flags `--audit-root <dir>`, `--audit-key-dir <dir>`. Old `--audit` + `--audit-key` still accepted (constructs a SharedRegistry). |
| **1.3** Per-engagement chain in handlers + report builder | `handlers.go` (handleEvaluate, handleInvoke, handleTransition) + `engagement.SQLiteStore` state-transition writes + `report.Build` + `ui_handlers` all consume the registry. Each engagement detail page reads its own chain. |
| **1.4** Per-engagement evidence keys | Add per-engagement encryption-key reference to the engagement record (lifecycle: keygen-on-create, store ref). Evidence dirs already scoped (`evidence/<id>/<inv>`); verify and document. |
| **1.5** Migration helper | `auspex-audit migrate-shared-to-per-engagement <old.jsonl> --root <new-root> --key-dir <key-dir>`. Verifies old chain end-to-end first; refuses on mismatch. Splits by engagement_id, regenerates each chain with fresh HMAC keys, records a migration audit entry per chain. |
| **1.6** Policy lint warning | `policy.Lint`: warn when `AuditConfig.LedgerPath` doesn't contain `{id}` template; same for `HMACKeyRef`. Helps customers catch misconfigured single-chain policies at policyc-check time. |
| **1.7** Docs + README refresh | `04-SIGNET-INTEGRATION.md` clarifies per-engagement chain expectations. `09-REPORTING-AND-EVIDENCE.md` documents key lifecycle. README reflects the new flag set. |

**Exit criteria.** Two engagements run concurrently with isolated chains, each verifiable independently. Tampering with one engagement's chain doesn't affect the other's verification. `demo.sh` continues to work without changes.

## Week 2 — Evidence integrity + amendment system

**Goal.** An engagement isn't static — scope expands, classification changes, ROE evolves. Today the policy is signed once and immutable. Federal customers will demand the amendment story. Plus evidence at rest needs encryption.

| PR | Scope |
|----|-------|
| **2.1** Evidence encryption at rest | `internal/evidence/cipher.go`: AES-GCM per-engagement encryption. `wrapper.WriteEvidence` accepts a key from the engagement record. Manifest carries `enc_algo` + `nonce`; bundle hash covers ciphertext. `auspex-report` decrypts via key resolver (same registry shape as audit). |
| **2.2** Amendment types + state machine | `internal/policy/amendment.go`: 5 shapes (`Expansion` / `Contraction` / `Re-classification` / `ROE` / `Authority`) per [02-SCOPE-AS-CODE.md](02-SCOPE-AS-CODE.md). Each amendment is a YAML diff + Ed25519 signature (authorizing_official's key). `engagement.SQLiteStore`: new `amendment_pending` state. State machine: `active → amendment_pending → active` (or contraction_pending). |
| **2.3** Amendment compiler + verifier | `auspex-policyc amend <amendment.yaml> --base <signet.yaml> -o <new-signet.yaml>`. Validates the diff is one of the 5 shapes. Expansion = scope additions only (refuse removals). Re-signs the resulting signet policy *or* chains amendment receipt to the original (decision: chain, so the original signature stays intact). `auspex-policyc verify-amendment` confirms the chain. |
| **2.4** `gate.AmendmentAuthorityCheck` | 12th gate check. Each amendment's signature must come from the engagement's authorizing_official key on file. Refuses amendments signed by anyone else. |
| **2.5** `gate.AmendmentInFlightCheck` | Refuses tool invocations during `amendment_pending` state. Exception: requests issued before the amendment landed (timestamp comparison). |
| **2.6** RFC 3161 audit anchoring | `internal/audit/anchor.go`: pluggable timestamp authority interface. File-fallback TSA for tests. HTTP TSA client (optional, behind `--tsa-url` flag). `Writer.Anchor()` periodically writes a TSA-signed timestamp entry. `auspex-audit anchor <chain> --tsa <url>`. |
| **2.7** Amendment UI | `/ui/engagements/{id}/amendments` page: list, propose, approve. Form per amendment shape with proper input types. |

**Exit criteria.** A scripted demo: SOW expanded mid-engagement (Expansion amendment), gate immediately respects the new scope. Same demo with Re-classification amendment elevating data class triggers wrapper restrictions. Audit chain anchored every N entries with verifiable TSA token.

## Week 3 — Wrapper expansion

**Goal.** Breadth equals product value. Each new wrapper exercises different parts of the platform — Sliver tests cleanup machinery, nuclei tests templated execution, masscan tests rate limits. By week's end, the platform handles a realistic recon-through-implant test surface.

| PR | Scope |
|----|-------|
| **3.1** masscan wrapper (T1 fast) | Subprocess wrapper, JSON output parsing. Allowlist tightly bounded (no script-engine, no banner-grab modes). Rate-limit budget exercised hard — `--max-rate` is forced to a safe ceiling derived from policy `RateBudgets.TotalPPS`. |
| **3.2** subfinder wrapper (T0 passive) | Project Discovery's subfinder. Passive sources only (no active probing). Findings: `subdomain` (one per host). |
| **3.3** gowitness wrapper (T0 screenshot) | Headless Chrome via gowitness. Per-host PNG written to evidence dir. Findings: `screenshot` (asset, evidence_path, perceptual_hash). `ProducedArtifacts`: screenshot files (`cleanup_method=delete_after_engagement_close`). |
| **3.4** nuclei wrapper (T2 templated) | Subprocess wrapper, JSONL output. Operator selects `-t` templates by name from a policy-side allowlist. BurnClass: medium (active scanning with payloads — louder than nmap). |
| **3.5** Sliver wrapper part 1 (T4 deploy) | Subprocess wrapper around sliver-server CLI. Generates implant binary (`ProducedArtifact: implant_binary`). Staging is a separate explicit invocation, not bundled. Cleanup obligations: `implant_retire` (network call to sliver-server). |
| **3.6** Sliver wrapper part 2 (cleanup verifier) | `internal/cleanup/verify_sliver.go` predicate: `implant_no_callback` (checks sliver-server session list). Wires into engagement close gate — refuses close while a Sliver session is active. |
| **3.7** Wrapper smoke-test harness | `test/wrapper-smoke/`: end-to-end harness exercising each wrapper against a known-fake target. CI uses fake-X stand-ins where the real binary isn't present (same pattern as the nmap/httpx tests already shipped). |

**Exit criteria.** 9 wrappers operational. Sliver wrapper demonstrates the cleanup machinery: deploy implant → try to close engagement → refused with `cleanup_pending` → retire implant → close succeeds. Smoke-test harness runs in CI.

## Week 4 — Multi-agent orchestrator skeleton

**Goal.** The actual product. Until now we've shipped infrastructure. This week ships the agent layer that turns auspex from "gated tool runner" into "AI red team". Three agents: **Strategist** (planning), **Auspex** (recon), **Mercury** (reporting). All gate-aware. All rigrun-routed.

| PR | Scope |
|----|-------|
| **4.1** Agent core types | `internal/agent/types.go`: `Agent` interface, `Plan`, `Step`, `Critique`. `internal/agent/loop.go`: propose → `gate.Evaluate` → if-allow → execute / if-refuse → re-plan. Maximum re-plan attempts before escalating to operator. |
| **4.2** rigrun client (or stub) | `internal/llm/client.go`: HTTP client to rigrun. If rigrun isn't deployed, ship a deterministic stub that returns canned plans (CI-friendly). Classification-aware routing config from engagement. |
| **4.3** Strategist agent | `internal/agent/strategist.go`: SOW + operator goal → ordered `Plan` of `Step`s (each Step proposes wrapper + target + params). LLM call returns structured output via JSON schema; the agent validates the schema before handing to the loop. |
| **4.4** Auspex agent (Recon) | `internal/agent/auspex.go`: takes a Step, runs `gate.Evaluate`, executes via wrapper if allow. On refuse: emits a `Critique` back to Strategist with the refusal detail; re-plan loop. On escalate: surfaces HITL prompt to operator (commitment receipt request). |
| **4.5** Mercury agent (Reporting) | `internal/agent/mercury.go`: findings → structured narrative sections (executive summary, methodology, findings, recommendations). Output integrates with the existing `auspex-report` renderer. |
| **4.6** auspex-agent CLI | New binary. `auspex-agent run --engagement <id> --goal "<text>"`. Drives Strategist → loop → Mercury chain. Streams progress to stdout; final report written to disk. |
| **4.7** Control-plane `/run` endpoint + UI | `POST /v1/engagements/{id}/run` accepts goal text. Streams agent progress via SSE. UI: agent run page with live event stream and a transcript of every gate decision. |

**Exit criteria.** One end-to-end agent run against the demo engagement: Strategist plans, Auspex executes recon (gate-aware, retry-on-refuse), Mercury writes report. Every gate decision audited; every wrapper invocation evidence-bundled. `demo.sh` extended to include an `auspex-agent run` step that the operator can watch.

## Week 5 — Buffer + polish

**Goal.** Federal-customer-presentable quality. Everything green in CI. Documentation refreshed. Performance acceptable.

| PR | Scope |
|----|-------|
| **5.1** GitHub Actions CI | `.github/workflows/test.yml` (go test on push, golden-file diff check), `.github/workflows/lint.yml` (gofmt, govet, staticcheck), `.github/workflows/release.yml` (tagged release builds binaries). |
| **5.2** CONTRIBUTING.md + ONBOARDING.md | For an incoming co-founder: codebase tour, how to add a wrapper, how to add a gate check, 1-day / 1-week / 1-month onboarding milestones. |
| **5.3** THREAT-MODEL.md refresh | Verify completeness against current architecture; update for v0.x. |
| **5.4** NIST 800-53 control mapping | For each relevant family (AC, AU, SC, SI), map to auspex implementation with file:line citations. AOs read these. |
| **5.5** Performance pass | `pprof` on demo run; identify hot paths. Optimize obvious wins (regex compilation reuse, repeated YAML marshals, gate cache cold-start). Document baseline numbers in the README. |
| **5.6** README final refresh | Reflect 9+ wrappers, agent runner, amendment system, per-engagement chains. "1-minute demo" video script (filmed from `demo.sh` output). |

**Exit criteria.** CI green on `main`. Onboarding doc tested by reading it cold and following the path. Performance baselines recorded. README reflects the operational reality.

## Cross-cutting

- **Memory hygiene.** When a finding is non-obvious or surprising, add a `feedback_*.md` or `project_*.md` memory entry (per the auto-memory spec) so future sessions don't re-derive it.
- **Test data.** `internal/policy/testdata/valid/acme-external.yaml` is the canonical fixture. When a feature changes the compiled output, regenerate `testdata/golden/acme-external.signet.yaml` and verify the diff is intentional.
- **Memory discipline.** If the in-memory state about which PRs are queued drifts from `git log`, trust git. Don't try to keep a separate ledger.

## Out of scope this push

- **Multi-tenant control plane.** Today's auth is bearer-token + single-operator-namespace. Multi-tenancy lands in Phase 5 per the strategic roadmap.
- **Mycelium real integration.** The rigrun client stub satisfies the agent loop in Week 4. Wiring through to actual mycelium-routed inference is Phase 5.
- **All remaining wrappers.** Burp, ZAP, BloodHound, NetExec, Impacket — Phase 2/3 work per the strategic roadmap. Nine wrappers covering recon→implant is enough to demonstrate the full lifecycle.
- **Federal ATO paperwork.** Compliance-mapping doc (Week 5) is the substrate; the actual ATO work is a separate workstream involving customer sponsors.
- **C2 framework selection beyond Sliver.** Mythic and Havoc are listed in [docs/08-TOOL-FABRIC.md](08-TOOL-FABRIC.md); they wait until Phase 7.

## Decision log (capture during execution)

When a non-obvious decision is made during a PR — e.g., "we picked AES-GCM over ChaCha20-Poly1305 because AES-NI is universal on federal hardware" — append a one-line entry to `docs/OPEN-DECISIONS.md` under a "Resolved during Phase 1" section. The decision log is the single most useful artefact for an incoming co-founder.

## Cadence

At the pace established in the prior session (8 features merged in ~2 hours), this plan represents ~32 PRs across 5 weeks. That's ~6-8 PRs/week, which is calibrated for sustainable solo execution while still leaving room for the inevitable 30% scope-discovery overhead.

If a week ends with PRs unfinished, slip them forward; do not skip exit criteria. The exit criteria are what an AO would actually check.
