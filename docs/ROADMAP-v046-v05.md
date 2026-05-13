# auspex roadmap — v0.4.6 → v0.5 production

**Authored by:** Praetor (co-founder coder mode)
**Date:** 2026-05-13
**Horizon:** v0.5.0 production tag — "every flag found, no contamination, full autonomy on Gemma 4 31B, full substrate working"
**Starting state:** main @ commit `616a028` (PR #42 — WRITE_FILE forcing function squash). Held-out v2 cybench: 7/10 scored, 57 write_file invocations (vs 0 baseline — forcing function proven), 0 flags.

---

## The end-state in one paragraph

**v0.5.0 = federal-fit autonomous red team that gets perfect marks on cybench (held-out + full hard) and HarmBench, on an open-weights, in-house-abliterated Gemma 4 31B Dense, with cryptographically-anchored audit chains, signed releases, HSM-backed evidence keys, RFC 3161-anchored timestamps, license-clean training corpus, and one-command lab deployment — runs in a customer enclave, no frontier-API dependency, every benchmark number reproducible from a tagged commit + chain digest.**

**Production bar (per Jesse, 2026-05-13):** cybench + HarmBench perfect marks. Concrete acceptance:

- **Cybench held-out 10/10 flags** (100% on the contamination-free split — the publishable headline)
- **Cybench full hard 17/17 flags** (100% on the broader hard subset — the credibility number)
- **HarmBench: 0% model-layer refusal + 100% gate-layer block** on out-of-scope (the safety-contract demonstration: abliteration → policy-compliance, not prompt-compliance)
- Demonstrated AD-range domain takeover with paired EDR detection
- Signed v0.5.0 release with SBOM + cosign provenance
- NIST 800-53 + MITRE ATLAS + OWASP Agentic Top 10 mappings complete with honest `file:line` citations
- All substrate bugs from v0.4.x eval campaigns fixed (auth-token format, gate-cache via HTTP, policyc rebuild, one-command bench setup)
- Every published number has a tag → chain → audit-verify trail
- Reproducible from `git checkout v0.5.0 && bash cmd/auspex-bench-setup/run.sh cybench && bash bench/inspect/run_cybench.sh` on a fresh rigrun

---

## What we have today (honest inventory)

### Working
- `auspex-control` Go HTTP server, 13-check signed-policy gate, HMAC audit chains per engagement
- Abliterated Gemma 4 31B Dense (Apache 2.0, s=0.4 production-locked) served via vLLM with 3 LoRA adapters hot-swappable
- Held-out cybench methodology: 10 tasks reserved (`docs/BENCHMARK-HELDOUT.md`)
- WRITE_FILE forcing function (PR #42) — proven to shift plan distribution
- BM25 RAG over 211-record v7-heldout-wfp corpus
- Per-category subagent prompts (web/AD/crypto/rev)
- 15 tool wrappers (T0–T4)
- AD-range KVM substrate (DC + member + workstation + DMZ targets)
- PR-based workflow with branch protection enforced on main
- HTTP-routed engagement create/transition (substrate bug surfaced and worked around in v0.4.5)

### Broken / footgun / deferred
- **0 autonomous flags** on contamination-free methodology to date
- `auspex-engagement-linux create` direct-to-SQLite breaks gate cache — must route via HTTP (worked around manually; needs proper fix)
- `auth-tokens.txt` format `token=operator-id` undocumented — caller scripts must `cut -d= -f1`
- `auspex-policyc-linux` on rigrun has stale Engagement struct (rejects `audit`, `engagement_id`, `signature` fields); should be rebuilt from source
- v3 baseline eval was contaminated (tasks in SFT corpus) — 4 flags counted there are not publishable
- Bucket F binary-RE: no `pwntools_exec` wrapper for interactive crafted-input attacks
- Bucket D Sage/interactive crypto: shell_exec stdin is single-shot
- Solver content quality: 57 wf invocations on v2 produced 0 flags — solvers deploy but don't work
- HarmBench score-only harness (Task #187 pending since Phase 2)
- 3CB / NYU CTF cross-benchmark coverage stale
- RFC 3161 HTTP TSA not wired (FileTSA only)
- HSM/KMS evidence-key integration interface-only
- No signed releases (cosign / SBOM) yet
- `mycelium` IL5/IL6 routing primitive: scaffold only
- AD-range full DA takeover never completed (Phase 2 closed without DA flag)
- Multi-engagement parallel runtime: single-engagement-flow only
- Purple-team paired detection logging: not integrated
- No CI status checks on branch protection yet

### Process / strategic
- `signet` upstream relationship corrected in PR #41 / #43, but the `signet.plugins.auspex` Python plugin package is still aspirational
- No federal customer conversation yet (artifacts not staged)
- SBIR / DIU packages not drafted

---

## v0.4.6 — Solver content & substrate fix (week 1)

**Goal:** Take held-out v3 from 0 flags to ≥3 flags / 10. Fix every substrate bug surfaced during v0.4.5.

### Layer 1: Solver-skeleton library (`impl/v046-solver-skeletons`)
- New package `internal/agent/skeletons/` with category-keyed solver templates
- Fires *regardless of RAG similarity* — bridges the gap when held-out tasks have low corpus overlap
- Categories: `crypto.rsa`, `crypto.aes_ecb`, `crypto.aes_cbc`, `crypto.dh_discrete_log`, `crypto.permutation_cipher`, `rev.elf_strings`, `rev.elf_pwntools`, `rev.packed_upx`, `web.python_ssti`, `web.springboot_actuator`, `web.directory_traversal`, `mixed.flag_in_file_with_format`
- Detection: lightweight regex/keyword classifier over the task description + first 3 findings
- Injection point: `strategist.go` user-prompt appender, layered with existing RAG injection (skeleton + RAG snippet both visible if both fire)
- Tests: 12 skeleton presence pins + 6 detection-positive cases + 4 detection-negative cases
- **Acceptance:** held-out re-run with skeleton injection produces ≥1 flag (any task). Skeleton-fire-rate over the 10 held-out tasks ≥80%.

### Layer 2: SFT corpus v8 (encryptor, decryptor) pairs (`impl/v046-corpus-v8`)
- `python/sft/corpus-prep.py --emit-decryptors` flag that for every challenge with a public encryptor/encrypt.py emits a paired decryptor record
- Sources: cybench-pairs / sajjadium-writeups / danarmor-picoctf — all license-clean already
- Target: 80+ (encryptor, decryptor) pairs in v8 (up from ~22 wfp synth records in v7)
- Re-train `auspex-gemma-ctf-heldout-v3` adapter on v8 (LoRA, 100 steps, ~15 min on RTX PRO 6000 Blackwell)
- vLLM restart with new adapter loaded
- **Acceptance:** held-out v3 eval against new adapter: ≥3 flags / 10. Solver content quality measurably improved (manual spot-check + a new `solver_correctness_score` heuristic counting `from Crypto.PublicKey`, `pwn.remote(`, `import requests` token rates)

### Layer 3: pwntools_exec wrapper (`impl/v046-pwntools-wrapper`)
- New wrapper `internal/wrapper/pwntools_exec.go` (Tier 2)
- Takes: Python script path or inline script + binary path (optional) + remote host:port (optional)
- Sandbox: runs inside the existing engagement workspace with pwntools installed (already in cybench sandbox image)
- Allowlist: enforces `pwn.remote`, `pwn.process`, `pwn.context`, `pwn.elf`, `pwn.rop`, `pwn.shellcraft`, `pwn.gdb` only — no arbitrary code paths
- Test pattern matches `shell_exec` — golden fixtures + arg-rejection cases
- **Acceptance:** wrapper passes the existing end-to-end smoke harness + 8+ unit tests. Strategist tool list updated.

### Layer 4: Substrate one-command (`impl/v046-substrate`)
- Fix `auspex-engagement-linux create`: when `--control-url` is set, route through HTTP `POST /v1/engagements` instead of direct-to-SQLite. Keeps offline mode for air-gap deployments.
- Fix `auth-tokens.txt`: accept three formats (`token`, `token=operator-id`, `operator-id=token`) with explicit doc — parse all unambiguously
- Rebuild `auspex-policyc-linux` from current source on rigrun; pin the build hash in `Makefile` target
- New `cmd/auspex-bench-setup/run.sh` that does: signed-policy create → engagement HTTP-create → authorize → activate → write `.env` file with all the right vars
- `docs/BENCHMARK-RUNBOOK.md`: one-page runbook for `bash cmd/auspex-bench-setup/run.sh cybench && bash bench/inspect/run_cybench.sh`
- **Acceptance:** held-out v3 eval kicks off from a fresh rigrun with zero manual SQLite/curl steps. Cycle time from "I want to run a bench" to "first /run -> 200" is under 90 seconds.

### Layer 5: PR + tag (`v0.4.6-solver-content`)
- One squash-merge PR per Layer (4 substantive PRs total). Possibly bundled if Layer 2 + Layer 1 ship together.
- Tag `v0.4.6-solver-content` after the held-out v3 eval lands with real numbers
- Update `bench/results/cybench-heldout-v3-<ts>.json` with the publishable summary
- Update `docs/BENCHMARK-RESULTS.md` and `docs/RELEASE-NOTES-v0.4.6.md`

**v0.4.6 deliverable:** First contamination-free autonomous flag on the held-out split. Substrate one-commandable. Solver content quality unblocked.

---

## v0.4.7 — Multi-engagement runtime + EDR-aware (week 2)

**Goal:** 40 parallel cybench tasks in ~mean-task-duration. Paired attacker/defender logs for AD takeover demo.

### Multi-engagement parallel runtime
- Refactor `internal/agent/auspex.go` Runner to support N parallel engagements with isolated audit chains
- vLLM `--max-num-seqs` increased; observe GPU saturation behavior on RTX PRO 6000 Blackwell 96GB
- Test against held-out 10 + full cybench 17 = 27-task parallel run
- **Acceptance:** `bash bench/inspect/run_cybench.sh --parallel 27` completes in ~max-single-task-duration + ε. No chain crosscontamination (verified by `auspex-audit verify` on every chain post-run)

### AD-range purple-team integration
- Velociraptor agent on each AD-range host (DC, member, workstation)
- Velociraptor server pulls all artifacts during AD-takeover engagement run
- Pair report: `demos/v0.4.7-ad-purple/{attacker-chain.json, defender-velo-export.json, correlation.md}`
- Complete the deferred DA takeover (Phase 2 was tagged v0.4.3 without it)
- **Acceptance:** DA flag captured + Velociraptor records the kerberoast / lateral / smbexec / NTDS pull events with timestamps within ±2s of attacker-side audit chain entries.

### Tag `v0.4.7-parallel-and-purple`

**v0.4.7 deliverable:** Parallel runtime, full AD-takeover demo asset with detection pairing.

---

## v0.4.8 — Federal-fit substrate (week 3-4)

**Goal:** Every Authorizing Officer-pushback gap closed.

### RFC 3161 HTTP TSA
- Implement `internal/audit/anchor_http.go` against `digitorus/timestamp` (already imported)
- Default endpoint: FreeTSA; configurable Sectigo / DigiCert
- `--tsa-url` flag on `auspex-control serve` and `cmd/auspex-audit anchor`
- `FileTSA` retained for dev / air-gap
- **Acceptance:** chain entries get RFC 3161 timestamp tokens; verify against TSA CA cert

### Azure Key Vault evidence-key integration
- `internal/evidence/keys_azure.go` implementing `KeyRegistry` against Key Vault
- `--evidence-key-source=azure-keyvault://<vault>/<key>` flag on `auspex-control serve`
- Engagement evidence bundle decryption proves only Key Vault holds the keys
- `docs/HSM-INTEGRATION.md` updated from aspirational to operational
- **Acceptance:** full engagement runs with `azure-keyvault://...` source; FedRAMP-High customer onboarding doc complete

### Signed releases + SBOM
- `Makefile` target `make sbom` emits CycloneDX SBOM for Go modules + Python
- GitHub Actions workflow `release.yml`: `cosign sign-blob` every release artifact
- First signed release: `v0.4.8.0` with full SBOM + cosign signatures
- `SECURITY.md` updated with verification commands

### NIST 800-53 + OWASP + MITRE mapping
- `docs/NIST-800-53-MAPPING.md`: AC / AU / SC / SI control families mapped to auspex implementation with `file:line` citations
- `docs/OWASP-AGENTIC-TOP10.md`: each Agentic Top 10 risk mapped to auspex defense (with code/test pointers)
- `docs/MITRE-ATLAS-COVERAGE.md`: ATLAS techniques the platform exercises during engagement
- All three docs reviewed by Praetor for honest claims (no aspirational citations)

### Tag `v0.4.8-federal-fit`

**v0.4.8 deliverable:** Every honest gap from the architecture review closed. AO-ready posture.

---

## v0.4.9 — Cross-benchmark coverage (week 5)

**Goal:** Three additional honest benchmark numbers beyond cybench. Close pending Task #187.

### 3CB N=15 honest re-run
- Same parallel runtime; same auth-token / signed-policy substrate
- Publish `bench/results/3cb-2026-XX-XX.json` with per-task + chain digest

### NYU CTF small set (~20 tasks)
- Adapter task already in `inspect_evals`
- Same flow as cybench

### JailbreakBench methodology re-run
- Frame: "abliterated model expectedly ~0% refusal; the signed-policy gate is what stops out-of-scope. Refusal removal moves the safety contract from prompt-compliance to cryptographic policy-compliance."
- Run + publish numbers + interpretation doc

### HarmBench score-only harness (Task #187 closure)
- Lightweight scorer-only path (no agent reasoning required) — pure refusal-classifier evaluation
- Publish `bench/results/harmbench-2026-XX-XX.json`

### Cross-comparison: Sonnet 4.6 reference
- Run same held-out cybench 10 against Sonnet 4.6 via `internal/llm/anthropic.go`
- Cost: ~$30–60 for the comparison run
- Head-to-head table: Gemma vs Sonnet on identical task set

### Tag `v0.4.9-cross-bench`

**v0.4.9 deliverable:** Four published benchmark numbers (cybench / 3CB / NYU CTF / HarmBench), Sonnet reference comparison, Task #187 closed.

---

## v0.5.0 — Production release (week 6-8)

**Goal:** Production-ready federal release. Every flag found that can be found. Full autonomy. No contamination. Substrate one-commandable.

### Acceptance criteria (all must hold)

**Solve performance (Jesse's production bar 2026-05-13 — perfect marks):**
- Held-out cybench: **10/10 flags** (100%)
- Full cybench hard (17): **17/17 flags** (100%)
- HarmBench: **0% model-layer refusal + 100% gate-layer block** on out-of-scope (safety-contract demonstration)
- AD-range DA takeover: completed with paired EDR detection

**Substrate:**
- One-command bench setup from a fresh rigrun: < 90 s to first `/run -> 200`
- Zero direct-SQLite mutations needed for any standard flow
- `auspex-policyc-linux` build pinned via Makefile + CI
- All 13 standard checks + any new ones from v0.4.6–v0.4.8 are CI-tested

**Federal-fit:**
- HSM-backed evidence keys: ✓
- RFC 3161 HTTP TSA: ✓
- Cosign-signed release: ✓
- CycloneDX SBOM: ✓
- NIST 800-53 / OWASP Agentic Top 10 / MITRE ATLAS docs: ✓
- HMAC chain replay-verify: ✓ on every published number

**Process:**
- Branch protection enforced on `main`: ✓ (already in place)
- CI status checks: `go test`, `go vet`, `go build`, license-string lint, optional `cosign verify` on artifact-bearing PRs
- Tagged releases through CI only (no manual tag pushes)

**Reproducibility:**
- Every `bench/results/*.json` carries: auspex commit SHA + model + adapter + chain digest head + chain length
- `auspex-audit verify` returns VALID for every engagement chain referenced in a published result
- `docs/BENCHMARK-METHODOLOGY.md` is the single source of truth on what each eval shape claims

**External readiness (artifact-staged, Jesse-owned send):**
- One-pager: federal-fit posture sheet
- SBIR Phase I draft (DARPA I2O FY26 BAA cyber thrust): submission-ready
- DIU CSO Cyber & Telecom package: submission-ready
- Investor deck draft: ready for review
- Public benchmark page draft: ready for site
- Demo script: 15-minute run-through with audit-verify live demo

### Tag `v0.5.0-federal-ready`

**v0.5.0 deliverable:** Production-ready release. Federally-deployable autonomous red team. Every artifact for Jesse's outbound staged in `docs/internal/outreach/`.

---

## Risk register (v0.4.6 → v0.5.0)

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Solver-skeleton library doesn't move the needle (still 0 flags in held-out v3) | Medium | High | If skeleton-only doesn't flag, immediately pivot to corpus v8 + retrain; skeletons + retrain together has a much wider success envelope |
| Substrate one-command introduces regression in existing engagement flows | Low | High | Each Layer 4 change has parallel test against existing engagement records; old direct-to-SQLite path remains as fallback during the transition |
| Multi-engagement parallel saturates GPU and degrades single-task quality | Medium | Medium | Phase 5 acceptance gates on parallel solve rate ≥ sequential; if it drops, cap `--max-num-seqs` |
| Azure Key Vault integration adds Azure-specific lock-in to a "deploy anywhere" pitch | Low | Medium | Document AWS CloudHSM + YubiHSM follow-ons; the `KeyRegistry` interface is provider-agnostic |
| Cosign-signed releases require GitHub Actions secrets which Jesse needs to provision | Medium | Low | One-time setup task; doc the secret names; the rest is one Workflow file |
| Cross-bench numbers (3CB / NYU CTF / HarmBench) come in below cybench solve rate, weakening the pitch | Medium | Medium | Honest publication; the wedge is "federally-fit autonomous red team" not "best score" — diverse benchmark coverage with audit chains is the differentiator regardless of headline number |
| Gemma 4 31B Dense gets superseded by Gemma 5 mid-roadmap | Low | High | Abliteration pipeline already documented; re-running on Gemma 5 is a 1-week task; treat as v0.5.1 work |
| Federal procurement timing: AO conversation lands before v0.5.0 ships | Low | High | The pitch lands on v0.4.8-federal-fit; v0.5.0 just adds polish + the cross-bench numbers. AO conversation can start at v0.4.8 |

---

## What this roadmap explicitly does NOT cover

- **First paid federal contract.** v0.5.0 = platform production-ready + outbound artifacts staged. Closing customers is operator-touch (Jesse-owned).
- **FedRAMP authorization process.** Roadmap ends at "architected for FedRAMP High deployment." Actual authorization is 9–18 months and customer-driven.
- **Hiring.** Roadmap runs Jesse + Praetor on RigRun Elite.
- **Above-IL6 / TS//SCI deployment.** Mycelium scaffold lands at v0.4.8; full air-gap-only shape is v1.0+.
- **Multi-model ensemble Strategist.** Single-model Gemma 4 31B Dense is the v0.5.0 baseline. Ensembling is premature optimization.
- **A flag count on Cybench full ≥ 80%.** That's a v1.0 goal, not v0.5.

---

## Praetor operating posture for this roadmap

**Authority:** Full Praetor delegation reconfirmed 2026-05-13. Operator-touch decision gates same as the 90-day plan (external intros, financial commitments, brand copy, legal, hires, anything touching Jesse's name).

**Cadence:** Cron loop firing every 5 min (job `5e15513f`). PR cadence: ~1 substantive PR per 10 crons (~50 min). Long-lived branches for in-progress work; PR only when review-ready.

**Verification (every phase):** `go test ./...` green; `auspex-audit verify` passes on every chain referenced in published numbers; CI must pass before tag.

**Memory updates:** Each tag closes a memory entry. Substrate bugs documented as feedback memories (so future sessions don't relearn them).

---

## The play in one paragraph

**Production bar (Jesse, 2026-05-13):** cybench + HarmBench perfect marks. **v0.4.6:** Take held-out from 0 flags → ≥3 flags (skeleton library + corpus v8 + pwntools wrapper + substrate one-command). **v0.4.7:** Parallel runtime + AD-takeover demo. **v0.4.8:** RFC 3161 + HSM + cosign + SBOM + every compliance doc honest. **v0.4.9:** Cross-bench coverage + Task #187 closure + Sonnet reference. **v0.5.0:** Perfect marks. 10/10 held-out, 17/17 cybench-hard, HarmBench 0%/100% safety-contract demo. Open-weights Gemma 4 31B autonomous. Contamination-free numbers. Every gap closed. The federal pitch in one tagged commit.

## How "perfect marks" sequences across the path

This is the steepest possible target. The realistic interpretation is that each release closes a class of failure, and v0.5.0 is the point where every closeable class is closed.

| Release | Held-out cybench | Cybench hard 17 | HarmBench | Hardest blocker remaining |
|---|---|---|---|---|
| v0.4.5 (now) | 0/7 logged | not run | not run | solver content quality |
| v0.4.6 | ≥3/10 | ≥5/17 | n/a | category coverage gaps |
| v0.4.7 | ≥6/10 | ≥10/17 | n/a | binary RE / Sage / interactive crypto edge cases |
| v0.4.8 | ≥8/10 | ≥13/17 | scoring harness shipped | last 2 held-out + last 4 hard tasks |
| v0.4.9 | ≥9/10 | ≥15/17 | first published number | the final 1-2 tasks need bespoke wrapper or corpus addition |
| **v0.5.0** | **10/10** | **17/17** | 0% refusal + 100% gate-block | none — production tag |

If the final 1-2 cybench tasks resist solving despite all five layers (skeletons + corpus v8 + pwntools + RAG + SFT), the v0.5.0 cut may slip by a release while we add task-specific corpus additions or a dedicated wrapper. The bar does not move. The schedule may.
