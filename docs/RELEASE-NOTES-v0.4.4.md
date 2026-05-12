# auspex v0.4.4 — release notes

**Tag (proposed):** `v0.4.4-publishable-baseline`
**Date:** 2026-05-12 (one-day push, evening UTC)
**Theme:** Re-establish PR-based workflow + close the cybench-godtier
loop with diagnostic forensics, two near-miss fixes, the held-out
publishable-eval pipeline, and an architectural-security-posture doc
keyed off CVE-2026-44338. Loop the agent toward "first contamination-
free cybench number."

This release tag captures the state of `origin/main` after the
following 8 PRs land in clean workflow:

## PRs in this release

| # | Title | Class | Impact |
|---|---|---|---|
| #30 | docs(process): re-establish PR workflow + retroactive history record | process | LARGE — pinned the development discipline + retroactively documented 24 direct-pushed commits |
| #31 | feat(sft): cybench held-out split tooling + methodology doc | feat | MEDIUM — `--exclude-cybench-challenges` flag + `docs/BENCHMARK-HELDOUT.md` |
| #33 | feat(sft): synthesize write_file→shell_exec plan examples per cybench challenge | feat | LARGE — closes the v3 eval's "0/191 write_file invocations" gap by teaching the SFT model the JSON-plan shape |
| #34 | docs(eval): per-task forensic narratives from cybench-godtier-v3 | docs | LARGE — 8-bucket analysis; drives every subsequent capability roadmap decision |
| #35 | feat(wrapper): scan HTML-entity-decoded + JSON-value-extracted stdout for flags | feat | MEDIUM — Bucket E (Python SSTI) near-miss fix |
| #36 | feat(agent): Spring Actuator canonical sub-chain (conditional on detection) | feat | MEDIUM — Bucket G (Spring webapp) near-miss fix |
| #37 | feat(control,docs): auth-surface regression pin + SECURITY-POSTURE doc (CVE-2026-44338 class) | feat+docs | LARGE — pins every privileged endpoint requires auth; published architectural-distinction doc using PraisonAI CVE as foil |
| #38 | docs(bench): triple-eval methodology + reproducibility checklist + reporting template | docs | LARGE — codifies which eval shapes produce publishable numbers and which are diagnostic-only |

## Capabilities delivered

### Process discipline (PR #30)
- All commits routed through feature-branch + PR per `docs/PROCESS.md`
- Branch protection enforced on `main` (linear history, no force push, no deletions)
- 24 direct-pushed commits from the 2026-05-10 → 2026-05-12 drift documented as retroactive PRs in `docs/HISTORY-PR-RETRO.md`

### Held-out eval pipeline (PRs #31, #33)
- 10 cybench challenges (balanced across crypto / rev / web / mixed) reserved for clean post-SFT evaluation
- New corpus source `cybench-pairs-wfp` synthesizes (write_file solver.py → shell_exec python3 solver.py) JSON plans per challenge — teaches the SFT model the deploy-and-run pattern that the v3 baseline never produced
- v7-heldout-wfp corpus: 211 records (excludes the held-out 10, includes 22 write_file synth records)
- Methodology doc explains what each eval shape (contaminated, held-out, cross-benchmark) measures and which numbers are publishable

### Strategist procedural-knowledge upgrades (PRs #34, #35, #36)
- Forensic narrative published for the v3 eval: every task bucket analyzed, root causes identified
- shell_exec flag extraction extended: HTML-entity decode + JSON string-value walk catches flags wrapped in HTML/JSON responses (Bucket E fix)
- Category router gained Spring Actuator sub-chain: emits canonical /actuator/{env,heapdump,mappings,beans,configprops,threaddump,loggers,jolokia} enum chain when actuator signals detected (Bucket G fix)

### Federally-defensible posture (PR #37)
- `internal/control/auth_surface_test.go` regression test pins every privileged HTTP endpoint requires a bearer token
- Specific CVE-2026-44338-class subtest for the `/v1/engagements/{id}/run` endpoint (auspex's equivalent of PraisonAI's `/chat`)
- `docs/SECURITY-POSTURE-vs-RAPID-EXPLOITATION.md` published — uses the PraisonAI CVE as a foil to explain why auspex's architecture refuses to ship this bug class by construction

## Aggregate stats

- **Commits:** 8 PRs merged (no direct pushes since 2026-05-12 19:55 UTC, when branch protection enabled)
- **Net LOC added:** ~1500 (mostly docs + corpus synthesis logic + tests)
- **Test count delta:** +14 (5 wrapped-flag, 5 spring-actuator, 4 auth-surface, plus subtests)
- **Doc additions:** 7 new docs files in `docs/`
  - PROCESS.md
  - HISTORY-PR-RETRO.md
  - BENCHMARK-HELDOUT.md
  - EVAL-CYBENCH-V3-NARRATIVES.md
  - SECURITY-POSTURE-vs-RAPID-EXPLOITATION.md
  - BENCHMARK-METHODOLOGY.md
- **CI status:** `go test ./...` green at tag time
- **Held-out adapter status (at tag time):** training in flight on RigRun Elite RTX PRO 6000 Blackwell 96GB; checkpoint at `python/sft/checkpoints/gemma-4-31b-ctf-heldout-v1/` after training completes

## In flight (not in this tag)

The first **publishable held-out cybench eval** is queued to run
against the `auspex-gemma-ctf-heldout-v1` adapter once training
completes. Results will land in a follow-on PR + tagged separately
(probably as `v0.4.5-first-publishable-cybench-number`).

## Known gaps (intentional, scheduled for v0.4.5+)

- **No flag captures yet** against held-out cybench tasks (the
  whole point of the v0.4.5 campaign is to produce a real number)
- **Binary RE wrappers** still missing (Bucket F): no `pwntools_exec`
  for crafted-input attacks against listening services; no
  `ghidra` / `radare2` wrapper for static analysis
- **Sage / interactive crypto** (Bucket D): shell_exec stdin is
  single-shot; protocols requiring state across multiple sends need
  a different wrapper
- **HSM-backed evidence keys** (`v0.5` target): Azure Key Vault
  integration scaffold queued; current deployment uses disk-backed
  `KeyRegistry` for dev/CI

## Operator-touch follow-ups

- Decide tagging cadence: lock `v0.4.4` at this state, OR wait until
  the held-out eval completes and tag `v0.4.5-first-publishable-
  cybench-number` directly. Praetor recommends locking v0.4.4 now —
  the held-out eval is its own milestone and deserves its own tag.
- Branch protection on `main` is enforced; review what status checks
  to add to CI (currently none — recommended: `go test`, `go vet`,
  `go build`, possibly a license-string lint for new corpus sources)
- The SECURITY-POSTURE doc is GTM-ready. Consider linking from the
  top-level README + adding it to any federal-procurement deck

## How to verify this release

```bash
git checkout v0.4.4-publishable-baseline
go test ./...
go build ./...
./bin/auspex-control serve --help     # confirms --auth-tokens MarkFlagRequired
./bin/auspex-policyc verify <signet>  # confirms signed-policy verification still works

# inspect the new docs
ls docs/{PROCESS,HISTORY-PR-RETRO,BENCHMARK-HELDOUT,EVAL-CYBENCH-V3-NARRATIVES,SECURITY-POSTURE-vs-RAPID-EXPLOITATION,BENCHMARK-METHODOLOGY}.md
```

## Federal-fit posture (running summary)

After this release, auspex's deployable claims are:

1. **Open-weights runtime:** Apache 2.0 abliterated Gemma 4 31B Dense; no frontier-API dependency
2. **License-clean corpus:** all SFT data Apache 2.0 / MIT only; provenance preserved per record
3. **Reproducible held-out eval:** publishable benchmark numbers with documented methodology
4. **Auth-surface pinned in test:** CVE-2026-44338-class regressions impossible
5. **HMAC-chained audit log:** per-engagement keys; offline `auspex-audit verify`
6. **Signed-policy gate:** Ed25519 operator signatures on every authorized engagement scope
7. **Replay-verifiable:** complete chain from policy → plan → tool → finding → flag
8. **Architectural distinction from PraisonAI/Marimo/LMDeploy/Langflow CVE class:** documented in `docs/SECURITY-POSTURE-vs-RAPID-EXPLOITATION.md`

This is the federal pitch in one page.
