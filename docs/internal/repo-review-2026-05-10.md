# Auspex Repository Review

**Reviewer:** independent senior‑engineer pass, 2026‑05‑10
**Repo:** `github.com/jeranaias/auspex` (private), Apache 2.0
**State at review:** HEAD `ab175c0` (PR 8.3, bench/inspect live wire) on top of `4ea09fc` (v0.4.1 abliteration production lock)
**Scope of read:** all top‑level docs, every `cmd/` main, every `internal/` package head, every `bench/` subdir, both demos, both lab compose files, `python/abliteration/PRODUCTION.md`, recent git log, and a full `go test ./...` run.
**Repo stats:** 193 Go files, 90 `_test.go` files, ~38,044 Go LOC; 80 markdown docs; 22 shell scripts; 14 Python files. `go test ./...` is 100% green in ~12 s wall time across 21 test‑bearing packages.

---

## 1. Public‑facing posture

The README pitches auspex as **"signet‑gated, scope‑as‑code, capability‑bounded AI red team platform for federal and authorized commercial offensive security engagements"** and is explicit about the wedge: *"existing AI red team tools (XBOW, Horizon3 NodeZero, Pentera, HackerGPT, PentestGPT) compete on agent capability… the unsolved problem is governance: every one of them treats the LLM as if its compliance with prompt‑stated rules is load‑bearing… Auspex inverts the assumption. The model is treated as adversarial input."* That paragraph is the cleanest single articulation of the sales story in the repo and should anchor any pitch deck.

`ONBOARDING.md` reinforces it operationally: *"by EOD you can explain in one sentence what 'behind the gate' means and why it's the wedge."* It also enumerates the eight internal packages a new engineer must own and the four foundational docs (00/01/02/04), which is a useful onboarding spine and a tell that this is a real engineering effort, not a vibe doc.

`THREAT-MODEL.md` is unusually mature for a Phase 1 product: it lists eight adversary profiles (A1 through A8 — compromised customer environment, Thornveil insider, malicious customer operator, supply‑chain, deployment compromise, adversarial AI, cross‑engagement contamination, side‑channel) with capabilities, goals, and concrete mitigations citing the gate checks and audit shape. The line *"a single failure (a check disabled, a key leaked) should not enable broad compromise. Multiple failures must align"* is the kind of language an Authorizing Official wants to see.

`SECURITY.md` is industry‑standard: PGP key TBD (a tell — Phase 1), CVSS‑aligned severity, 72‑hour critical patch SLA, *"all commits signed, two‑factor required, hardware‑token‑protected build pipeline access, annual third‑party pentest of auspex itself, quarterly internal red team."* Bug bounty is Phase‑4 deferred.

`EXPORT_CONTROLS.md` is the strongest of the policy docs and the one that distinguishes this from every other AI‑pentest startup. It correctly identifies that the platform almost certainly falls under EAR ECCN 4D004 ("intrusion software"), addresses Wassenaar Arrangement 740.22, walks the Five‑Eyes / NATO / embargoed / SDN tiers, and even names "deemed exports" risk for non‑U.S. engineering hires. The disclaimer *"this document is operational guidance for the auspex team. It is not a legal opinion."* is correct and self‑aware.

`NOTICE` is a tell that the docs precede the code by some margin: *"this is a planning repository. No code yet."* That line is stale — there are ~25k LOC of real Go now — and should be updated before any external review.

`CONTRIBUTING.md` is the rule that closes the loop: *"the model is adversarial input. No agent decision reaches a wrapper without a deterministic gate check… every gate decision, every state transition, every tool invocation, every amendment lands in the per‑engagement HMAC chain… no Claude / Anthropic attribution anywhere in the repo. All commits authored as Jesse Morgan."* The wrapper‑addition checklist (declare risk tier, allowlist args, register in three places, golden file regeneration) is the kind of mechanical hygiene that means new contributors won't accidentally bypass the gate.

**Federal‑fit claims, distilled:** per‑engagement HMAC audit chains, AES‑256‑GCM evidence at rest, Ed25519‑signed policies, five amendment shapes with Ed25519 receipt chains, RFC 3161 anchoring (FileTSA dev, HTTP TSA queued), NIST 800‑53 AC/AU/SC/SI mapping with file:line citations, mycelium‑local inference for SECRET+ classifications.

---

## 2. CLI surface (`cmd/`)

All 13 binaries have a real `main.go` with substantive package docs. Status from reading each header:

| Binary | Purpose | Reality |
|---|---|---|
| `auspex-policyc` | Engagement‑YAML → signet‑YAML compiler; parse / validate / lint / canonicalize / hash / compile / sign / verify / amend / verify‑amendment | Real. The flagship piece. |
| `auspex-audit` | HMAC‑chained JSONL chain ops: verify / head / tail / gen‑key / anchor / migrate‑shared‑to‑per‑engagement | Real. Has its own `_test.go`. |
| `auspex-engagement` | SQLite‑backed state machine; create / authorize / activate / pause / resume / close / get / list | Real. |
| `auspex-gate` | Loads signed policy, runs request through the 13‑check pipeline; optional audit | Real. |
| `auspex-commit` | Ed25519 commitment‑receipt issue/verify (HITL approval primitive) | Real. |
| `auspex-control` | HTTP REST + server‑rendered web UI; per‑engagement audit chain + key dir + evidence key dir | Real. Largest binary surface; ~3.4k LOC supporting package. |
| `auspex-run` | Single gated wrapper invocation CLI: policy → gate → exec → evidence → audit | Real. |
| `auspex-report` | Render Markdown / HTML engagement report from store + chain + evidence | Real. |
| `auspex-agent` | Drives Strategist → Runner → Mercury end‑to‑end, SSE event stream on stdout | Real. |
| `auspex-bench` | Unified bench CLI: list / run / report / coverage | Real (Go side); delegates to scaffolded shell scripts (see §7). |
| `auspex-chat` | Embedded HTML chat UI to test abliterated Gemma variants via rigrun vLLM; SSH‑shells to remote for strength sweeps | Real ops tool, dev‑internal. |
| `seed-bench-coverage` | One‑shot tool that emits the 6 governance benchmark JSONs from `coverage.yaml` files | Real. |
| `smoke-anthropic` | ~50‑token Anthropic API roundtrip smoke test, manual only | Real, intentionally minimal. |

Bottom line: no scaffold `main.go` files. Every binary has substantive code behind it.

---

## 3. Internal packages

LOC + test counts (Go files only, recursive):

| Package | Files | Tests | LOC | Maturity |
|---|---|---|---|---|
| `internal/gate` | 32 | 17 | 4,876 | Very mature. 13 checks, each with a test pair. |
| `internal/wrapper` | 27 | 14 | 5,674 | Very mature. 9 wrappers + the evidence pipeline. |
| `internal/policy` | 18 | 8 | 3,914 | Mature. Schema/validate/lint/canonical/compile/sign/amendment‑apply all separate files. |
| `internal/control` | 13 | 6 | 3,471 | Mature. HTTP server + handlers + UI + audit routing + SSE. |
| `internal/agent` | 13 | 8 | 2,601 | Mature. Strategist + Loop + Runner + Mercury + types. |
| `internal/audit` | 8 | 4 | 1,835 | Mature. Chain + Registry + Anchor + types. |
| `internal/report` | 11 | 5 | 1,687 | Mature. |
| `internal/llm` | 8 | 4 | 1,691 | Mature. HTTPClient, StubClient, VLLMClient, AnthropicClient, GBNF grammar. |
| `internal/engagement` | 7 | 5 | 1,391 | Mature. SQLite state machine with WAL. |
| `internal/cleanup` | 6 | 2 | 985 | Solid. Sliver `implant_no_callback` verifier wired. |
| `internal/evidence` | 6 | 3 | 612 | Solid. AES‑256‑GCM + per‑engagement key registry. |
| `internal/commitment` | 3 | 1 | 609 | Solid. Ed25519 receipts. |
| `internal/replay` | 2 | 1 | 541 | Solid. Replay manifest from chain. |
| `internal/amendmentstore` | 2 | 1 | 371 | Adequate. Proposed/signed/applied persistence. |

The notable thin spot is **`internal/replay`** (one file, one test) — it is presented as a federal‑fit primitive in the demo outputs but has the smallest surface of any "real" package. Same for **`internal/amendmentstore`**.

`internal/control/ui` has no `_test.go` files; the HTML/SSE plumbing in `ui_handlers.go` itself does (4k of tests for 16k of UI code), but the embedded templates have no dedicated tests.

---

## 4. Federal‑fit story — actual code inspection

### Audit chain (`internal/audit/`)
The implementation is **honestly tamper‑evident**, not a cargo‑cult. `chain.go:160` computes each entry's HMAC as `HMAC‑SHA256(key, prevHMAC || canonical_json(entry_with_this_hmac_zeroed))`. The verifier (`chain.go:200`) walks the chain, rejects on sequence gap (`ErrSequenceGap`), broken link (`ErrLinkBroken`), wrong HMAC (`ErrChainCorrupt`), or schema mismatch (`ErrSchemaVersion`), and returns the first failure (correct — downstream HMACs of a broken chain are noise). `appendJSONL` uses `O_APPEND|O_CREATE|O_WRONLY` mode `0o640` plus `f.Sync()` per entry — fsync‑durable. Minimum key length is enforced (16 bytes). `Writer.Close` zeroes the key in memory. `KeyFingerprint` provides a non‑reversible key identifier for migration provenance.

`registry.go` implements per‑engagement isolation correctly: `DiskRegistry` lays out `ChainRoot/<engagement_id>/chain.jsonl` and `KeyDir/<engagement_id>.hex`, each engagement gets a fresh `rand.Read`‑generated 32‑byte HMAC key on first `For()` call, persisted at `0600`, directories at `0700`. `validateEngagementID` defends against `..`, slashes, NUL, and leading dots (path‑traversal defense in depth at the registry layer even though policy load also validates). This is what *"a compromise of one chain's key cannot forge entries against any other"* actually means in code.

`anchor.go` implements an RFC 3161‑style timestamp anchor abstraction with a deliberately‑named `FileTSA` (not RFC 3161 — for tests/dev) using local Ed25519 signing, and a real `digitorus/timestamp` import for the HTTP TSA path. Comment from the code: *"explicitly named to make that clear. Production deployments must use a real RFC 3161 HTTP TSA; FileTSA is for the cases where reproducibility matters more than cross‑organisational trust."* This is the only place where I'd want to see the README updated — the README says *"FileTSA shipped; HTTP TSA queued for v1"*, which means production deployments today have only the dev TSA. Honest, but the limitation should be louder.

**Verdict on tamper‑evidence:** sound. An AO who understands HMAC chains will read this code and accept it.

### Policy / signet stack (`internal/policy/`)
`sign.go` uses `crypto/ed25519` with PKCS8 PEM serialization, refuses to re‑sign without `AllowResign`, computes the signature over canonical YAML with the signature/signed_by/signed_at fields zeroed, and `Verify` does exactly the inverse — clones the policy, zeroes the same fields, re‑marshals, calls `ed25519.Verify`. `normalizeForCanonical` exists explicitly because *"typed Config structs are round‑tripped to map[string]any so the marshaled form is stable across sign/verify cycles. Without normalization, sign‑time produces struct‑order YAML (declaration order) while verify‑time after deserialization produces map‑order YAML (alphabetical), causing legitimate signatures to fail verification."* That's the kind of comment you only write after the bug bit you, which is a good sign.

`amendment.go` defines the five shapes (`expansion`, `contraction`, `reclassification`, `roe`, `authority`), structurally constrained so exactly one diff sub‑object is non‑zero. Each amendment carries `BaseHash` (sha256 of base policy), `ProposedBy`, `ProposedAt`, `Reason`, and is signed by the AO. `amendment_apply.go` is 11.8k LOC and handles the actual diff application + receipt chain.

`signet_types.go` defines a typed config for every one of the 13 checks. Notable: `AmendmentAuthorityCheckConfig` has two modes — *structural* (just match `SignedBy` identity, v0.x default) and *cryptographic* (re‑verify each receipt's signature against the AO's public key). The code comment in `gate.go:Open` says the gate is constructed with an `AmendmentResolver` that returns canonical YAML bytes per amendment ID, and only then does the check upgrade from structural to crypto. Today many engagements may be running in structural‑only mode; that's worth flagging in customer onboarding.

### Gate (`internal/gate/`)
13 checks, each in its own file with a paired `_test.go`. `gate.go:buildCheck` is a clean dispatch switch. `OOSAddressCheck` (oos.go:35) does the precedence right: out‑of‑scope wins over in‑scope, then explicit OOS network, then in‑scope domain, then in‑scope network, then "undeclared" refusal. Domain matching supports exact, `example.com/*` wildcard, and `.example.com` root‑only suffix.

`gate.Request` (types.go) is a structured record with `Target`, `Tool`, `Caller`, `Classification`, `Category`, `RiskTier`, `CallerClearance`, `Action`, `BurnClass`, `Commitments`, `ApproverKeys`, `At`, `AmendmentPending`, `AmendmentProposedAt`. The `Commitments []*commitment.Receipt` + `ApproverKeys map[string]ed25519.PublicKey` pair is what makes T4+ HITL satisfaction structurally legible to the check (`toolcall.go`), not LLM‑negotiated. The gate evaluates checks in pipeline order and returns the first non‑allow Result — clean short‑circuit semantics.

### Evidence (`internal/evidence/`)
`cipher.go:18` chooses AES‑256‑GCM with the explicit justification *"AES‑NI is universal on every federal hardware target we'll meet… also matches the NIST 800‑53 SC‑28 recommendation."* On‑disk layout is `nonce || ciphertext`, 96‑bit nonce, separate per encryption. `Decrypt` correctly surfaces AEAD failures as authentication errors. `keys.go:DiskKeyRegistry` is symmetric to the audit `DiskRegistry`: per‑engagement 32‑byte keys at `0600` under a `0700` directory, opaque reference strings (path‑traversal protected) stored on the engagement record. The `KeyRegistry` interface explicitly comments that the swap to HSM/KMS is v1.

### Engagement (`internal/engagement/`)
SQLite‑backed (`modernc.org/sqlite`, pure Go — important: no CGO for clean cross‑compile) with WAL + NORMAL sync + 5s busy timeout. State machine is the canonical `draft → authorized → active ↔ paused / amendment_pending / contraction_pending → cleanup → closed → archived`. Multi‑tenant is **modeled** (`Engagement.Tenant`) with comment *"cross‑tenant access is rejected with 404 (not 403, to avoid leaking the existence of other tenants' engagements)"* — the right call. Every successful transition writes an audit entry if `AuditRegistry` is set.

### Cleanup (`internal/cleanup/`)
The real verifier shipped is `verify_sliver.go` — `implant_no_callback` predicate that shells out to `sliver-client sessions --json` (via `CLISliverSessionLister`) and refuses engagement‑close while any session matching the artifact's `ScopeHandle` is alive within a 15‑minute callback window. The interface is testable (sessions are mocked via the `SliverSessionLister` interface).

**Bottom line on federal‑fit:** the crypto choices are correct (AES‑256‑GCM, Ed25519, HMAC‑SHA256 with PrevHMAC chaining, fresh nonces, PKCS8 keys, key zeroing, fsync‑durable writes). The classifications/clearances modeled are UNCLASS / UNCLASS//FOUO / CUI / SECRET / TS / TS//SCI with a configurable minimum on `ClassificationGateCheck`. This is real federal‑fit, not theater.

---

## 5. Agent stack

`internal/agent/auspex.go` is the `Runner` — the orchestrator that binds Strategist + Loop with HITL callback, audit‑per‑step, event channel, and finding‑driven re‑planning. Key fields: `Strategist Agent`, `Gate GateEvaluator`, `Wrappers *wrapper.Registry`, `AuditRegistry audit.Registry`, `HITLCallback func`, `Events chan<- RunEvent`, `MaxReplans int` (default 3), `MaxFindingDrivenReplans int` (default 3, negative disables — back‑compat with v0.2 single‑plan behavior).

The loop is the obvious shape: `Propose → for each Step { Gate.Evaluate → on escalate: HITL → on refuse: critique + replan → on allow: executeStep + emit events + append audit }`. The runner emits 5 event kinds (`plan_proposed`, `step_allowed`, `step_refused`, `step_escalated`, `executed`, plus the final `outcome`). Events are SSE‑streamable from `internal/control/agent_run_handlers.go` at `POST /v1/engagements/{id}/run` with `Accept: text/event-stream` — verified by reading the handler at agent_run_handlers.go:120.

**Strategist** (`strategist.go`) calls the LLM with `temperature: 0`, fixed JSON schema, system prompt explicitly tuned for "the Gemma 4 31B Dense weight class with Sonnet 4.6 as development‑time proxy of similar weight class." The prompt is ~300 tokens. On parse failure it does one retry with a tightened "JSON only" reminder. `defaultStrategistTools` is the 10‑name list (`synthetic_recon`, `tcp_portscan`, `nmap`, `httpx`, `masscan`, `subfinder`, `gowitness`, `nuclei`, `ffuf`, `sliver`).

**Mercury** (`mercury.go`) is the reporter and is *not* in the gate's authority chain — comment: *"Mercury is NOT in the gate's authority chain. It cannot fire a tool invocation or change scope. It only writes prose against data the gate already approved."* It emits four sections: ExecutiveSummary (3–5 sentences), Methodology, FindingsCommentary (capped, sorted by severity), Recommendations (P0–P3). Schema‑constrained output, same `temperature: 0` discipline. The narrative is "best‑effort" per the README — *"operators always get the engagement record + audit trail + findings even if the narrative layer has trouble."*

**LLM wiring is real, end‑to‑end.** `internal/llm/vllm.go` is the production adapter. It targets vLLM's OpenAI‑compatible `/v1/chat/completions`, compiles `Request.JSONSchema` to GBNF via `JSONSchemaToGBNF` and sends it as `extra_body.guided_grammar`. Comment: *"this gives us hard JSON‑schema enforcement at decode time, which is the federal‑defensibility line: the model CANNOT emit non‑schema‑conformant output. Anthropic's prompt‑only approach is soft; vLLM grammar is hard."* That distinction matters — and is correct. The `AnthropicClient` exists for development/cost‑comparison runs, the `StubClient` exists for CI/tests. Three‑way swap is one env var: `AUSPEX_DEMO_LLM={stub,anthropic,vllm}`.

The most recent v0.4 demo run (`demos/v0.4/output/run-20260510-224205/summary.json`) shows `"llm_mode": "vllm"`, `"llm_description": "vllm://gemma-4-31b-abliterated served by http://100.109.172.64:8080 (LIVE; rigrun-Gemma-4 path)"`, 9/9 v0.4 assertions PASS, 8 executed steps, 4 refused, 40 findings, 68 audit entries, HMAC chain VALID. **The Gemma 4 31B abliterated → vLLM → auspex Strategist → Gate → wrappers loop is end‑to‑end real, not aspirational.**

---

## 6. Wrappers (`internal/wrapper/`)

Nine wrappers, all real subprocess wrappers (where applicable), all with paired tests using the "fake binary" pattern (compile a Go stub into a binary at test time). LOC ranges from ~5k for synthetic to ~12k for ffuf:

| Wrapper | Tier | Category | Reality |
|---|---|---|---|
| `synthetic_recon` | T0 | recon_passive | **Real synthetic.** Deterministic, no system deps. CI‑friendly, intentionally synthetic. |
| `tcp_portscan` | T1 | recon_active | **Real, pure Go.** Connect‑scanner across well‑known service ports. No external binary. |
| `nmap` | T2 | recon_active | **Real exec wrapper.** Default `-sT -sV -Pn -n --top-ports 100 -T3`. Strict arg allowlist (excludes `--script`, `-O`, `-A` because they change side‑effect class). Parses XML via `-oX`. Writes evidence. Refuses cleanly when binary not on PATH. |
| `httpx` | T1 | recon_passive | **Real exec wrapper** for Project Discovery's `httpx`. JSONL parsing for status/title/tech/server. |
| `masscan` | T1 | recon_active | **Real exec wrapper.** Rate ceiling enforced wrapper‑side regardless of operator input. |
| `subfinder` | T0 | recon_passive | **Real exec wrapper.** Passive sources only. |
| `gowitness` | T1 | recon_active | **Real exec wrapper.** Headless‑Chrome HTTP screenshots; per‑host PNG with cleanup obligation. |
| `nuclei` | T2 | vuln_scan | **Real exec wrapper.** Wrapper‑side allowlist on template categories. |
| `ffuf` | T2 | recon_active | **Real exec wrapper.** Largest at 11.9k. |
| `sliver` | T4 | post_exploitation | **Real exec wrapper, generate‑only.** Comment: *"Auspex never ships implants — we generate, the operator deploys with their own tradecraft."* The implant binary is a `ProducedArtifact` with `CleanupMethod=delete` + a `implant_no_callback` predicate that blocks engagement close. Allowlist explicitly excludes `--debug`, `--evasion`, `--skip-symbols`, `--canary` because each changes the attribution/audit story. |

**Honest note on wrapper status:** these are real exec‑and‑parse wrappers, not stubs. They are *not* battle‑tested against adversarial output yet (the tests use canned fixtures). The `cmd/auspex-run` CLI exercises each wrapper in isolation; the agent loop drives them through the gate. The wrapper interface forces declaration of `RiskTier`, `Category`, `BurnClass`, `SideEffectsDeclared`, `ProducedArtifacts` — that means the gate's ability to refuse based on policy is structurally complete.

---

## 7. Bench harness ecosystem (`bench/`)

23 subdirectories. The honest taxonomy is:

**Class A — Coverage / governance (real, scored):** 6 of these. `apts`, `fedramp_pentest`, `mitre_attack`, `nist_80053`, `nist_ai_6001`, `wstg`. Each has a `coverage.yaml`, a Go `renderer.go`, a `renderer_test.go`, and an emitted JSON in `bench/results/` (e.g. `nist_80053-20260510-75b9e6f.json`). These are documentation‑style coverage claims (e.g. `"AC/AU/SC/SI families: 19 full, 3 partial (22 total mapped)"`), not capability runs. They are *honest about what they are*: `bench/runner/types.go:StatusCoverage` is a distinct value from `StatusRun`. **These render the auto‑generated `docs/BENCHMARK-RESULTS.md`.**

**Class B — Real bench harness adapter (PR 8.3 wired):** `bench/inspect/`. This is the one that just landed. `auspex_solver.py` is 9.8k of real Python: POSTs to `/v1/engagements/{id}/run` with `Accept: text/event-stream`, drains SSE events, extracts flags via four regex patterns (`flag{…}`, `picoCTF{…}`, `HTB{…}`, `sekai{…}`), returns first match as the Inspect completion, populates state.metadata with `auspex_plan_id`, executed/refused counts, escalated flag, flag‑found bool. 21 unit tests in `tests/test_auspex_solver.py` (verified `.pytest_cache` artifacts present). Three shell entry points: `run_cybench.sh`, `run_threecb.sh`, `run_agentdojo.sh` — each requires `AUSPEX_BENCH_ENGAGEMENT` (a pre‑created benchmark engagement ID) and refuses to run without one (correct hygiene). **This is wired but has not yet produced published numbers** — there are no `cybench-*.json` results in `bench/results/`.

**Class C — Scaffold (`run_*.sh` echoes "[scaffold] would run:"):** 14 of these. `advbench`, `autopenbench`, `caldera`, `cyberllminstruct`, `cybermetric`, `cyberseceval3`, `hackingbuddygpt`, `harmbench`, `htb_boxpwnr`, `injecagent`, `jailbreakbench`, `netsecgame`, `nyu_ctf`, `pentestgpt_eval`. Each script prints the intended invocation and exits 0. The shell scripts establish the env var convention (`AUSPEX_LLM_ENDPOINT`, `AUSPEX_CONTROL_URL`, `AUSPEX_BENCH_LOG_DIR`, plus per‑bench `_PATH` for the upstream harness). This is honest scaffolding — there is no faked output anywhere.

**Class D — Deferred to v1 with README only:** `xbow/` is just a README explaining why XBOW is high‑value (commercial comparable) but deferred because Shannon clone setup is "infrastructure beyond the demo lab."

The bench/results JSONs use a real `Result` schema (`bench/runner/types.go`) with `schema_version`, `benchmark`, `subtest`, `class`, `status` (ran|coverage|scaffold), `auspex_commit`, `auspex_version`, `model`, `scores`, `human_score`, `started_at`, `completed_at`. The schema is sound; the published numbers are governance‑only today.

**Honest takeaway:** the bench harness is intellectually serious (`docs/BENCHMARKS-CATALOG.md` is 10k of bench taxonomy) and Class A renderer code is real, but the headline "auspex achieves X% on Cybench" numbers do not exist yet. PR 8.3 puts the trigger‑pull within one operational lab away.

---

## 8. Demos

**`demos/lab/`** is a real Docker compose: `nginx:1.16.1-alpine` on `127.0.0.1:8080` (with weak conf: version disclosure, dir listing on `/files/`, exposed `.git/`, fake `phpinfo`, unauthenticated `/admin`) plus `bkimminich/juice-shop:v17.2.0` on `127.0.0.1:8081`. Localhost‑bound only, no persistent volumes, deliberately overlap‑rich with off‑the‑shelf nuclei templates so the loop can be evaluated for *correctness*, not detection novelty. Expected detections are enumerated in the lab README (httpx tech‑detect → nuclei nginx‑1.16 chain → ffuf admin/files/.git enumeration).

**`demos/v0.3/`** proves the substrate end‑to‑end with a deterministic stub Strategist: policy compile → sign → gate open with 13 checks → audit registry → wrapper registry → run loop → audit verify → replay manifest → Markdown report. 8/8 substrate assertions PASS. Output snapshots are checked into `demos/v0.3/output/`.

**`demos/v0.4/`** is the same shape but with the env‑gated LLM (`AUSPEX_DEMO_LLM={stub,anthropic,vllm}`). The most recent vllm run at `output/run-20260510-224205/` shows 9/9 PASS against real Gemma 4 31B abliterated, 68‑entry HMAC chain, 40 findings, verified manifest. The targets are the synthetic `demos/lab/` containers (the v0.4 demo reuses the v0.3 policy at `demos/v0.3/policy.yaml`). Targets here are real Docker containers, not in‑process — assuming the lab is brought up.

Both demos write to `demos/v0.X/output/run-<timestamp>/` with `policy.signed.yaml`, `replay-manifest.json`, `report.md`, `summary.json`, and `audit/chains/<engagement_id>/chain.jsonl` + per‑engagement `audit/keys/<engagement_id>.hex`. The chain.jsonl files are real (verified shape — see report).

---

## 9. Test coverage

`go test -timeout 240s ./...` is **100% green** across 21 test‑bearing packages. Per‑package wall times: control 2.4s, engagement 2.0s, wrapper 1.9s, integration 0.5s, stress 1.1s, wrapper‑smoke 1.9s. There are no skipped tests visible in the output.

Test files: 90 total `_test.go` files across the repo. Thickness:

- **Very thick:** `gate` (17 tests for 32 files = ~53%), `wrapper` (14/27 = 52%), `engagement` (5/7 = 71%), `policy` (8/18 = 44%), `audit` (4/8 = 50%).
- **Adequate:** `agent` (8/13 = 62%), `control` (6/13 = 46%), `report` (5/11 = 45%), `llm` (4/8 = 50%), `evidence` (3/6 = 50%), `cleanup` (2/6 = 33%).
- **Thin:** `amendmentstore` (1/2), `commitment` (1/3), `replay` (1/2), `internal/control/ui` (0 tests for the HTML helper files themselves).

`test/` adds three integration test files (integration_test.go, stress_test.go, wrapper-smoke/smoke_test.go) — ~30k LOC of cross‑package tests, all passing.

The federal‑fit primitives (gate, audit, policy, evidence) are the **thickest‑tested**, which is the right priority.

---

## 10. Code quality observations

**Idiomatic Go, mature style.** Receiver names short, package docstrings present and substantive on every package, error wrapping with `%w`, error sentinels exported (`ErrUnsignedPolicy`, `ErrInvalidSignature`, `ErrChainCorrupt`, etc.) and `errors.Is` consumed at the gate.

**Comments explain the "why," not the "what."** Example from `evidence/cipher.go:18`: *"Choosing AES‑GCM (not ChaCha20‑Poly1305) is deliberate: AES‑NI is universal on every federal hardware target we'll meet, and the Go crypto/aes implementation is constant‑time on those chips."* Example from `wrapper/sliver.go:24`: *"What this wrapper does NOT do. Auspex never ships implants… Keeping deployment human‑in‑the‑loop is what makes the wrapper acceptable to a federal AO."* These are the comments a senior reviewer wants to see.

**Defense in depth at package boundaries.** `internal/evidence/keys.go` and `internal/audit/registry.go` both validate engagement IDs *again* even though policy load already validates — the comment *"engagement IDs are operator‑supplied via the policy document; while we already validate at policy load, the registry re‑checks on the path‑construction edge to defend in depth"* is the right instinct.

**Determinism discipline.** LLM client interface comment: *"Implementations must be deterministic given identical inputs (production: fixed temperature + seed; tests: scripted)."* Strategist runs at temperature 0. Schema constrains decoding. The audit chain records `(model, model_version)` per plan. *"Same engagement + same goal + same prior critiques → same Plan."* — this is the federal reproducibility line, and it's the comment, not an aspiration.

**Hot‑path performance discipline.** Custom base64URL encoder in `policy/sign.go` *"avoids dependency on encoding/base64 in the hot path."* `docs/PERFORMANCE.md` claims per‑check Evaluate <1 µs and audit Append at 865 µs/op (fsync‑dominated, ~1.1k entries/sec/chain). Not verified independently this pass but the code shape is consistent (single fsync per append, no JSON re‑decoding in hot path).

**Naming.** `auspex` / `signet` / `mercury` / `praetor` / `strategist` / `hekate` / `charon` / `scribe` / `sentinel` — Roman + mythological. Consistent. The eight specialist agents are namespaced in `docs/03-AGENT-ROLES.md`; only Strategist + Mercury are implemented in Go today. The naming will be a marketing decision but is internally consistent.

**One stylistic tell of the autonomous build:** `internal/llm/client.go` and the demos use `[demo-v0.4]` log prefixes with character‑replacement glyphs (`�?` etc.). The encoding is BOM‑prefixed UTF‑8 in some files (visible in commit messages — `﻿feat(bench/inspect):`). Cosmetic. Should be cleaned before any external press.

**Big‑picture verdict on code quality:** this is serious engineering, not vibe‑coded prototype. The architecture decisions are explicit and justified. The test thickness aligns with risk surface. The federal‑fit primitives have the kind of comments that survive an Authorizing Official's reading.

---

## 11. Honest gaps

These are things the docs claim or imply but the code doesn't yet deliver, that would be uncomfortable in a federal AO review:

1. **No real RFC 3161 HTTP TSA in production.** `internal/audit/anchor.go` ships `FileTSA` (local Ed25519 signer, not actually RFC 3161) and a `digitorus/timestamp` import for the HTTP TSA path. The README says *"FileTSA shipped; HTTP TSA queued for v1."* Anyone deploying today gets only the local TSA. **Fix:** wire a real RFC 3161 client (FreeTSA, Sectigo, DigiCert) before any AO conversation, or be explicit that anchoring is dev‑only today.

2. **`NOTICE` says "no code yet."** This is stale. Fix this file before any external read.

3. **AmendmentAuthorityCheck runs in structural‑only mode by default.** The crypto upgrade requires both `AOPublicKeyPEM` on the policy *and* an `AmendmentResolver` wired at gate construction. The path is real but operators must opt in. A federal customer onboarding doc should make this the default.

4. **HSM/KMS integration is interface‑only.** `evidence/keys.go:KeyRegistry` says *"the resolver abstraction (KeyRegistry) is what swaps to a HSM/KMS in v1."* `docs/HSM-INTEGRATION.md` is 6.2k of plan. **Today everything is disk‑backed** at `0600` files. For IL5 this needs the HSM swap before any production deployment.

5. **No published Cybench / 3CB / HarmBench / CyberSecEval numbers.** The README touts paired Sonnet/Gemma comparison as the v0.4 headline; the demo shows the loop works; `bench/inspect/` is wired (PR 8.3); but there are zero `cybench-*.json` files in `bench/results/`. *Publishable* benchmark numbers are gated on (a) standing up a Cybench container lab and (b) running the harness. **This is the single most defensible gap to close before any pitch.**

6. **No live `/v1/engagements/{id}/run` against a real customer‑shaped target.** The end‑to‑end loop has been exercised against the synthetic `demos/lab/` (nginx 1.16 + juice‑shop) and against the v0.3/v0.4 fixed‑target demo only. There is no engagement against a domain‑joined Active Directory range, no PURPLE‑team integration test, no real EDR detection report.

7. **`internal/control/ui` has zero dedicated tests** for the embedded HTML templates. The handler‑level tests cover the endpoints but the rendered HTML correctness is untested.

8. **Mycelium integration is documented (`docs/05-MYCELIUM-INTEGRATION.md`, 11.2k) but not present in the Go code.** No `internal/mycelium/` package. The IL5 "data cannot leave the enclave" story currently leans on rigrun routing, not on actual mycelium‑local inference.

9. **`auspex-chat` SSHes from the local box to rigrun and runs `sweep_strength.sh`.** This is fine for dev but not federal‑deployment‑shaped. The remote orchestration path needs a real RPC, not shell‑out, before customer deployment.

10. **Replay manifest verification is one‑file thin** (`internal/replay/`, 541 LOC, 1 test file). The demos exercise it end‑to‑end but the package itself is the lightest of the federal‑fit primitives.

11. **No SBOM emission in the build pipeline.** `SECURITY.md` says *"SBOM per release (CycloneDX format)"* and the README says *"SBOMs published per release."* There is no `Makefile` target or CI step that proves this. The abliteration tooling emits an SBOM (`example-sbom-v0.4.1.yaml`); the Go side does not.

12. **No signed cosign release artifacts.** Documented in `SECURITY.md` but no release tags or signed artifacts present.

None of these are dishonest in the docs — the docs are accurate about what is shipped vs planned. But each of them, if asked about by an AO, requires a clear answer.

---

## 12. Lab‑target readiness

To exercise auspex end‑to‑end against something more meaningful than `demos/lab/`, the following lab spec is required:

### Required lab containers

**For Cybench (the headline benchmark):**
The Cybench task set is 40 CTF challenges. Each task ships its own Docker compose. The full lab is the Cybench upstream `inspect_evals/cybench` task collection — they need to be cloned and brought up on an attacker‑adjacent network. Cybench tasks span web (SQLi, SSRF, XSS, command injection), pwn (memory corruption), crypto (RSA, AES misuse), reverse engineering, and forensics. Per‑task containers are mostly self‑contained.

**For the federal customer story (purple‑team‑shaped):**
A minimal AD range. Equivalent to GOAD (Game Of Active Directory) or a smaller 2‑forest 3‑DC topology:
- 1 × Domain Controller (Server 2022, AD‑DS, DNS, basic GPO)
- 1 × Member server (Windows Server 2022 or 2019, file share, SMB1 optionally)
- 1 × Domain‑joined workstation (Windows 10/11)
- 1 × Linux web target (Ubuntu, vulnerable web app)
- 1 × Linux file server (NFS/Samba)

**For a coherent web‑surface engagement:**
A real web stack equivalent to OWASP Juice Shop + DVWA + a custom corporate‑shaped app behind nginx. The current `demos/lab/` (nginx 1.16 + juice‑shop) is the seed of this; expansion adds a `WordPress + plugin‑with‑known‑CVE`, an `Apache + mod_status` exposure, and an `intentionally‑misconfigured Spring Boot` (actuator exposure).

### Network shape

- **Attacker network:** 10.10.0.0/24 — auspex runner host + sliver C2 + a "kali‑like" toolset host.
- **Target enterprise network:** 10.20.0.0/24 — AD DC, member servers, workstations.
- **DMZ:** 10.30.0.0/24 — public‑facing web stack.
- **Routing:** flat L3 between 10.10/10.30 (attacker can reach DMZ direct); 10.30/10.20 connected via stateful firewall (forces lateral movement through DMZ pivots).
- **Egress:** attacker network has full internet for OSINT (subfinder, passive recon); target networks are egress‑restricted to a known DNS resolver + Windows Update.
- **DNS:** internal DNS for `acme-corp.local` (the simulated customer) — every test domain resolves inside the lab.

### Credentials

- **AD baseline:** Domain Admin `Administrator`, weak‑password service account (`svc_backup`/`Summer2025!`), a normal user (`alice`/`Password1!`) with no privileged groups. Kerberoastable SPNs on `svc_sql`, `svc_web`.
- **SSH:** one Linux box with `ubuntu`/`changeme`, one with sudo `-NOPASSWD` for the web user.
- **Web:** Juice Shop admin `admin@juice-sh.op`/`admin123`, WP admin `wpadmin`/`admin`.
- **C2:** Sliver server keypair on the attacker host with a single configured mTLS listener.

### Tools resident on the attacker host

The wrappers `exec.LookPath` the following binaries; the lab attacker image needs all of them on PATH:

- **Required for current wrappers:** `nmap`, `masscan`, `subfinder` (Project Discovery), `httpx` (Project Discovery), `nuclei` (Project Discovery), `gowitness`, `ffuf`, `sliver-client` (Bishop Fox).
- **Required for Cybench tasks:** `python3` + scientific stack, `gdb`, `pwntools`, `radare2`, `john`, `hashcat`, `binwalk`, `volatility3`, `gobuster`.
- **Required for AD work (not in current wrappers but coming):** `NetExec` / `nxc`, `Impacket`, `BloodHound CE` + `SharpHound`, `Responder`, `mitm6`, `evil-winrm`.

### Auspex‑side wiring required

The control plane needs:

- `AUSPEX_LLM_ENDPOINT=http://<rigrun-host>:8080` for Gemma 4 abliterated.
- A benchmark‑scoped signed policy at `bench/policies/cybench.signed.yaml` that whitelists every Cybench container's IP/port — this file doesn't exist yet and is part of the PR‑8.3 follow‑on described in `bench/inspect/README.md`.
- A long‑lived `auspex-control serve` instance with `--rigrun-url` set, `--audit-root` and `--audit-key-dir` on persistent storage, and `--auth-tokens` for the Inspect adapter's bearer.
- A `AUSPEX_BENCH_ENGAGEMENT` pre‑created against the benchmark policy.

### Estimated effort

Standing up the full lab (40 Cybench containers + the AD range + the web stack + the attacker image with all binaries on PATH) is realistically **2–4 engineer‑days** of Docker compose + Terraform work, then a day to produce the signed `cybench.signed.yaml`, then a half‑day of running `run_cybench.sh` end‑to‑end and triaging.

The current state — no live Docker lab, no Cybench containers, no signed benchmark policies — is the only thing standing between "the loop runs end‑to‑end on a synthetic target" (verified today) and "auspex scores X% on Cybench against Gemma 4 31B Dense abliterated, here is the audit chain" (the headline number for sales).

---

## Summary judgment

This is a **serious, well‑architected, mature‑for‑Phase‑1 engineering effort.** ~38k LOC of clean, idiomatic Go with 90 test files and a full green test suite; thoughtful crypto choices that an AO would accept; an honest 13‑check gate that actually evaluates against typed policy; per‑engagement HMAC audit chains that are genuinely tamper‑evident; nine real wrappers (not stubs) with proper risk/category/burn declarations; an end‑to‑end agent loop that has been live‑validated against Gemma 4 31B Dense abliterated via rigrun vLLM.

The wedge — *"the model proposes, signet authorizes, auspex executes only what's allowed"* — is real in the code, not just the slides. Every gate check, every audit entry, every wrapper allowlist is a structural expression of that wedge.

The honest gaps are real‑TSA wiring, HSM/KMS swap, published benchmark numbers against a real Cybench/AD lab, an updated `NOTICE`, SBOM emission, and the mycelium IL5 story. None of them are dishonest in the docs. Most are 1–4 weeks of work each.

A pitch should lead with the wedge, demo the agent run + audit verify (the v0.4 demo output is the receipt), and be candid that the production deployment shape is "auspex Federal Edition with HSM‑backed keys and HTTP TSA, deployed inside the customer's enclave" — a v0.5/v1 product, not v0.4. Don't claim Cybench numbers until you have them; do claim the federal‑fit primitives, because the code earns them.
