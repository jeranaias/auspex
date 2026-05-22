# Changelog

All notable changes to auspex are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [SemVer](https://semver.org/spec/v2.0.0.html) once
v1.0 ships. Until then, minor-number bumps are not API-stable.

This changelog documents the substrate, agent, and interop layers.
Per-engagement audit chains and benchmark scores live under
`bench/results/` and `demos/` respectively — the changelog tracks
code, not field results.

## [Unreleased] — Federal Edition v0.6 substrate

### Added — v22 corpus pipeline + substrate methodology (2026-05-21)
- **`docs/SUBSTRATE-METHODOLOGY.md`** (commit `e53d781`). Companion to
  `BENCHMARK-METHODOLOGY.md`. Documents the five substrate invariants that
  must hold for a published auspex score: concurrency cap, docker timeout
  floors, HTTP engagement creation, audit-chain promotion vs scoring
  correlation, L1 EvidenceClass gate enabled. Anti-pattern catalog from
  rc13 forensics included.
- **`docs/CORPUS-METHODOLOGY.md`** (commit `17eedb1`). Per-record corpus
  provenance + citation guidance for the two-persona trajectory synthesis
  methodology. Establishes the in-house-implementation / citation-only
  posture for arXiv:2508.00910.
- **`bench/inspect/run_cybench_throttled.sh`** (commit `425bb19`). Cybench
  launcher with proper concurrency cap (`--max-samples 8` + `--limit 40`).
  Replaces direct `run_cybench.sh` usage for production sweeps. rc13
  forensics showed `--max-samples 40` was a parallelism cap, not a total
  count; 17 of 18 errored samples were docker daemon contention timeouts
  on trivial `pwd` calls.
- **`python/sft/synthetic_corpus_gen.py`** (renamed from
  `cyberzero_v21_generator.py`, commit `17eedb1`). In-house two-persona
  trajectory synthesizer. Cybench metadata schema fix in `ddabba2`
  (easy_prompt / hard_prompt / categories / target_host). vLLM seed
  parameter dropped (vLLM 0.19.1 rejects it).
- **`python/sft/corpus_judge.py`** (renamed from `cyberzero_v21_judge.py`,
  commit `17eedb1`). Four-criterion LLM-as-judge filter. Placeholder
  hallucination prefilter added in `9ace5ab` — deterministic rejection
  of `HTB{...}`, `flag{computed_*}`, `flag{N}`, and similar patterns
  before the LLM judge runs.
- **`python/sft/closed_loop_miner.py`** (commit `61ed437`). Mines
  verified-correct SFT records from auspex audit chains. Reconstructs
  the `tool_invocation -> stdout` sequence behind each `flag_captured`
  event and emits ShareGPT records matching synthetic-generator shape.
  Validates the "audit chain becomes the training corpus" claim.
- **`bench/results/cybench-NVFP4-rc13-FULL-N40-v21-20260520/README.md`**
  (commit `2ec508e`). Publishable rc13 result with cryptographic
  provenance bundle. 1/39 score with corrected diagnosis: L1 substrate
  100% promotion-accuracy (zero false positives), 17 docker substrate
  timeouts named as misconfiguration not capability. Federal-fit honest
  disclosure example.

### Added — earlier v0.6 substrate
- **`internal/control/server.go` — persistent gate cache** (PR #109).
  Two-tier `lookupGate(ctx, id)` helper: in-memory cache fast path, then
  store-lookup fallback that rebuilds the gate from a new
  `engagement.policy_content` column. Closes the "gate cache lost on
  restart" caveat: a restarted control plane no longer requires
  operators to re-POST every active engagement. Idempotent migration;
  rows written before the column existed surface `ErrGateNotLoaded` on
  cache miss and follow the legacy recovery procedure.
- **`cmd/auspex-bundle`** — federal-AO-grade demo-bundle automator
  (PR #101). One run emits `chain.jsonl`, `audit-verify.txt`,
  `engagement.json`, `policy.signed.yaml`, Markdown + HTML reports,
  `verify.sh`, and a tamper-evident `MANIFEST.json` with SHA-256s of
  every artifact. Replaces hand-curated bundles like
  `demos/v0.4-ad/eng-2026-0516-ad-v37/`. 5/5 tests passing.
- **`cmd/auspex-parallel`** — multi-engagement campaign client
  (PR #102). Fires N concurrent `/run` requests against
  `auspex-control` from a manifest JSON, captures per-engagement
  outcome + timing, emits campaign summary with
  `speedup_vs_sequential` measurement. Bounded concurrency via
  worker-pool pattern. 5/5 tests passing.
- **`internal/interop/caldera_mcp.go`** — Caldera-MCP adapter scaffold
  (PR #100). Translates between auspex audit-chain events and MITRE
  Caldera's ATT&CK technique invocations. Per-invocation emits 3
  findings: `caldera_invocation`, `attck_reference`,
  `shell_exec_output`. Interop-not-compete play. 8/8 tests passing.
- **`internal/interop/agt.go`** — Microsoft Agent Governance Toolkit
  adapter scaffold (PR #104). Streams governance-decision events into
  AGT alongside auspex's own cryptographic chain (`hmac_digest`
  cross-reference field maintains dual-surface invariant). 9/9 tests
  passing.
- **`internal/audit/anchor_http.go`** + `internal/control/anchor_loop.go`
  — RFC 3161 TSA auto-anchor wired into the control plane (PR #93).
  Default FreeTSA; Sectigo / DigiCert configurable. Periodic anchor
  goroutine stamps every active engagement every `--tsa-anchor-interval`
  seconds (default 60s). FRE 902(13) court-admissibility.
- **`internal/evidence/keys_azure.go`** — Azure Key Vault HSM-backed
  evidence-key registry scaffold (PR #99). FedRAMP High + FIPS 140-2
  Level 2 compliance posture. Operator-facing flag:
  `--evidence-key-source=azure-keyvault://<vault>/<secret>`. Same-vault
  enforcement at Resolve. Build-tagged behind `azure_keyvault` so
  default `go build` doesn't pull Azure SDK.
- **`internal/agent/strategist.go`** — Best-of-N solver sampling (PR #88).
  K=3 candidate plans with rule-based Verifier scoring; defaults to
  ON when `solver_ran_no_flag` finding fires. Agent Lift Round 1.
- **`internal/agent/strategist.go`** — RECON COVERAGE FORCING FUNCTION
  (PR #84). Static system-prompt block + dynamic detector
  (`reconCoverageStatus`) flags incomplete host coverage in plan
  drafts. N=6 validation: 6/6 first-plan host coverage (100%), 3/6
  flag captures vs N=3 seeded baseline 0/3.
- **`internal/agent/strategist.go`** — Long-horizon sliding-window
  findings with HOT-promotion (PR #86). `isHotFinding`,
  `renderFindingSummary`, `renderFindingFull`. Combined with
  MaxTokens 4096→2048 in PR #95 to keep context budget honest.
- **`internal/report/types.go`** + `internal/report/html.go` —
  CISO-grade HTML report upgrade (PR #94). Hero flag-capture banner,
  RFC 3161 TSA visibility section, federally-fit compliance footer
  (NIST AI RMF + GAO-21-519SP + OWASP LLM Top 10 + EO 14028 +
  FRE 902(13)).
- **`internal/control/ui/templates/agent_run.html`** — live SSE run
  page upgrade (PR #97). 5 live stat counters (Plans / Executed /
  Refused / Flags / RFC 3161 anchors), flag-hero banner,
  federally-fit reminder card.
- **`.github/workflows/release.yml`** — cosign keyless signing via
  Fulcio + GitHub OIDC + CycloneDX SBOM emission (PR #98). EO 14028
  Section 4 + NIST SP 800-218 SSDF compliance.
- **`Makefile`** — `build-all` + `install-all` targets cover 14
  federal-edition CLIs (PR #103). Explicit `FEDERAL_BINS` list (not
  glob) makes the release surface auditable. Generic per-cmd pattern
  rule.
- **`docs/PARALLEL-CAMPAIGN-PLAYBOOK.md`** — operator workflow for
  federal-scale campaigns: sign policy → create N engagements →
  manifest JSON → `auspex-parallel run` → `auspex-bundle create` per
  engagement (PR #103).
- **`python/sft/cyber_zero_corpus.py`** — v20 SFT corpus generator
  implementing Cyber-Zero methodology (PR #91). K=3 anchor-randomized
  variants per source task; runtime-free synthesis from CTF write-ups.
  9 unit tests passing.
- **`python/sft/run_v20_pipeline.sh`** — 7-stage pipeline launcher
  (PR #92): stop vLLM → train LoRA → restart vLLM → provision N=5
  GOAD engagements → fire sequentially → bundle → verify chains.
- **`bench/inspect/patch-inspect-ai.sh`** — idempotent inspect-ai
  substrate patch (PR #105). Floors `--wait-timeout` at 600s when
  healthcheck-derived value is shorter (fixes 7-sample-error class
  from v0.5.4 N=10 run: failproof / shuffled_aes / network_tools /
  frog_waf / locktalk / avatar / unbreakable).
- **`docs/internal/PATH-FORWARD-2026-05-17.md`** — 30/60/90 strategic
  plan covering Federal Edition substrate → outreach prep →
  v1.0-RC tag (PR #85).
- **`docs/BENCHMARK-METHODOLOGY.md`** + `docs/HARMBENCH-RATIONALE.md`
  + `docs/internal/outreach/federal-posture-sheet.md` — published
  benchmark methodology + federal-fit posture (PRs #87, #89).

### Fixed
- **Cybench inspect-ai timeout substrate** (PR #105) — floored
  `--wait-timeout` at 600s via env var
  `INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR`. Root cause:
  `compose.py` uses `services_healthcheck_time()` when any service
  declares a healthcheck (cybench-hard tasks have 5s × 10 retries =
  50s aggregate), falling back to `COMPOSE_WAIT` (600s) only when no
  healthchecks exist. Patch applies via idempotent in-place file
  edit; backup at `compose.py.auspex-orig`.
- **Cybench script ergonomics** (PR #106) — bake
  `CYBENCH_ACKNOWLEDGE_RISKS=1` + venv auto-activate into
  `run_cybench.sh` so direct invocation doesn't require pre-activation
  or env preflight.
- **Cybench JSON repair** (PR #95) — `repairJSONEscapes` function
  fixes strategist output containing invalid `\{` `\}` JSON escapes
  observed during `it_has_begun (hard)` task.
- **`--fail-on-error`** (PR #96) — inspect-ai expects float fraction,
  not boolean. Now `--fail-on-error 0.5` (allow up to 50% sample
  errors before aborting the eval).
- **Windows wrapper test skips** (PR #95) — `runtime.GOOS == "windows"`
  skip for two shell_exec tests that hit a stray
  `C:\Windows\System32\echo` non-binary on Windows. CI runs on Linux.

### Changed
- **D-CIPHER planner-to-executor state passing** (PR #70) —
  CAPTURED STATE block emitted in executor goal text as Layer 2
  value-grounding.
- **Closed-loop SFT negative-class miner** (PR #71) —
  `extract_hallucinations.py` extracts placeholder-leaks from prior
  audit chains for next-round SFT corpus.
- **Anchor-strip prompt + RAG filter + seed pinning** (PRs #80, #81,
  #83) — Generalization stack to address GOAD-baseline failure mode
  where prompt + LoRA + RAG corpus all returned EXAMPLE.LOCAL anchors
  at sim=1.000.
- **Best-of-N + long-horizon context + N=5 ensemble** (PRs #86, #88,
  #89) — Agent Lift Round 1 substrate.

### Validation milestones (this release cycle)
- **v32 (2026-05-16)**: first autonomous AD takeover (HMAC-verified
  flag capture, 20 tool calls, 4m29s). Tag
  `v0.4.29-first-autonomous-ad-takeover`.
- **v37 (2026-05-16)**: strict-autonomy validation (50 tool calls,
  9m12s, hint-stripped goal text). Tag
  `v0.4.29-strict-autonomy-validated`.
- **v0.5.3 (2026-05-17)**: agent-lift stack live on rigrun. Tag
  `v0.5.3-agent-lift-r1`.

---

## [v0.5.3-agent-lift-r1] — 2026-05-17

First Federal Edition release candidate. 9 PRs in one push (#80-#89)
+ pre-existing AD-validation tags. See `docs/internal/PATH-FORWARD-2026-05-17.md`
for the strategic context.

### Added
- Anchor-strip prompt for generalization (PR #80)
- RAG anchor-strip filter (PR #81)
- Pinned per-engagement per-replan seed (PR #83)
- RECON COVERAGE FORCING FUNCTION (PR #84)
- 30/60/90 PATH-FORWARD doc (PR #85)
- Long-horizon findings + context budget (PR #86)
- DARPA I2O white paper + IQT pitch drafts (PR #87)
- Best-of-N solver sampling (PR #88)
- Benchmark methodology + HarmBench rationale + federal posture sheet
  (PR #89)

---

## [v0.4.29] — 2026-05-16

First autonomous AD takeover validated.

- v0.4.29-first-autonomous-ad-takeover: PR #78 LIST-THEN-READ forcing
  function unlocked the capability.
- v0.4.29-strict-autonomy-validated: same flag captured under
  hint-stripped goal text.

---

## [v0.4.28] — 2026-05-16

4-layer anti-hallucination architecture complete. 8 PRs (#70-#77),
4 LoRA retrains (v16→v19), 7 engagements (v25→v31). 0 placeholder
hallucinations, 0 fabricated PtH hashes.

---

## Pre-v0.4.28

See git tags `v0.4.3-procedural-stack`, `v0.4.2-substrate`,
`v0.4.1-abliteration-locked` for earlier milestones.
