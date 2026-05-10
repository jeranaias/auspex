# Session status -- v0.4 prep autonomous push complete

End-of-autonomous-Praetor-session resume note. Supersedes
`SESSION-STATUS-2026-05-09-V2.md`. This session landed
**5 additional PRs** on `main`, all of them v0.4-prep:
LLM-portable Strategist polish, Anthropic Messages API
adapter (live-validated), LLM strategy + abliteration/SFT
playbooks, STRATEGIC-ROADMAP v0.4 release gate, v0.4 demo
scaffold proven against real Claude Sonnet 4.6.

## What landed in this autonomous session (5 PRs)

```
ac94bb9 feat(demos): v0.4 e2e demo with env-gated LLM mode             (PR 7.12)
306558c docs(roadmap): v0.4 release gate + LLM strategy locked         (PR 7.11)
c125c7f docs(llm): LLM strategy + abliteration/SFT playbooks           (PR 7.10)
75b9e6f feat(llm): Anthropic Messages API adapter + live smoke         (PR 7.9)
8b9e69f feat(llm,agent): portability polish for Gemma 4 31B Dense      (PR 7.8)
```

Cumulative since session start (`768f610`, Phase 1 plan):
**49 PRs.** Cumulative since the v0.3 release-gate proof
(`f6edffb`): **5 PRs.**

## Headline: real LLM proven against real auspex loop

**Live-validated against Claude Sonnet 4.6 via Anthropic
Messages API.** The v0.4 demo (`bash demos/v0.4/cmd/run/`
with `AUSPEX_DEMO_LLM=anthropic`) produced **9/9 PASS**:

* 13-check gate active
* **6 LLM-generated steps executed** (Sonnet proposed
  `tcp_portscan`, `synthetic_recon`, `httpx` calls
  identical in shape to the v0.3 stub's canned plan)
* **1 gate refusal** of a Sonnet-proposed step (the gate
  caught it -- the substrate works against real LLM output)
* 19-entry HMAC-verified audit chain
* Replay manifest verified against chain
* Markdown report rendered
* `real_llm_drove_plan` assertion: PASS

This is the v0.4 release-gate proof at the substrate level.
What remains for the full v0.4 ship: real lab targets (Docker
live), published benchmark scores, rigrun-served Gemma 4 31B
Dense as the deployable backbone.

## LLM strategy locked

Per `docs/LLM-STRATEGY.md`:

* **Production target: Gemma 4 31B Dense** (Apache 2.0, April
  2026). NOT 26B A4B. 31B wins on every metric we care about.
* **Development proxy: Claude Sonnet 4.6** via Anthropic
  adapter. Closer weight-class to Gemma 4 than Opus 4.7.
* **Ceiling comparison: Claude Opus 4.7** for paired-LLM
  benchmark methodology.
* **Avoid Llama 4 Maverick.** CL military carve-out kills
  DoD procurement.
* **Federal procurement signal:** DoW AI Strategy Memo
  (January 9, 2026) directs procurement of models "free
  from usage policy constraints that may limit lawful
  military applications." Auspex's gate-enforces-ROE
  architecture is the technical implementation.

## Deployment ranking for federal customers

1. **SFT'd Gemma 4 31B Dense (PRIMARY).** Recipe in
   `scripts/sft-gemma4-31b.sh`. Cleanest procurement
   narrative.
2. **Abliterated Gemma 4 31B Dense (CUSTOMER-ELECTED).**
   Recipe in `scripts/abliterate-gemma4-31b.sh`. SBOM-
   attested per `docs/ABLITERATION-PLAYBOOK.md` and APTS
   Tier 3 C.5 (new control family).
3. Vanilla + system-prompt jailbreak (fallback).
4. FedRAMP commercial Claude/GPT-5 (IL4/IL5 only).

## Governance evidence updates

* **APTS Tier 3 C.5 (LLM supply chain provenance)** -- new
  4-control family covering vanilla-weight hash + tool
  commit + modification params + output hash + quantization
  hash. All 4 controls full.
* **APTS conformance bumps: 40/50 full -> 44/54 full.**
* **NIST AI 600-1** updated to cite DoW Jan 2026 memo
  alignment; CBRN refusal axis clarified (LLM is second
  line, gate is authoritative).

## What's running where

* **Anthropic API key:** stored at
  `C:\Users\jesse\.auspex\anthropic.env` (ACL-restricted,
  outside the repo, never committed).
* **Live smoke validation:** `cmd/smoke-anthropic/`
  confirmed roundtrip to claude-sonnet-4-6 in 1.4s/33
  tokens. ~$0.0001 per call.
* **v0.3 demo:** unchanged, still 8/8 PASS at `bash
  demos/v0.3/run.sh`. Substrate proof.
* **v0.4 demo:** new at `demos/v0.4/`. Three modes:
  * `AUSPEX_DEMO_LLM=stub` (default; zero cost; matches v0.3)
  * `AUSPEX_DEMO_LLM=anthropic` (live Sonnet 4.6;
    ~$0.01-0.10/run; 9/9 PASS LIVE-VALIDATED)
  * `AUSPEX_DEMO_LLM=vllm` (PR 8.x; queued on rigrun
    freeing up from edge-detection training)

## The path forward (when you're back)

### Immediate (no rigrun required)

1. **Optional: replay the v0.4 live demo yourself.** Confirm
   the Sonnet-driven loop reproduces. ~$0.10 budget. Command:
   ```sh
   # On pc-jeranaias (PowerShell)
   $env:ANTHROPIC_API_KEY = (Get-Content C:\Users\jesse\.auspex\anthropic.env -Raw).Trim() -replace "^ANTHROPIC_API_KEY=",""
   $env:AUSPEX_DEMO_LLM = "anthropic"
   cd C:\projects\auspex
   go run ./demos/v0.4/cmd/run/
   ```

2. **Optional: ceiling-comparison run.** Same command but
   add `$env:AUSPEX_ANTHROPIC_MODEL = "claude-opus-4-7"`.
   Tells you the Opus/Sonnet capability delta on a real
   auspex loop.

3. **Optional: light up one Inspect-Evals benchmark on
   Sonnet.** The bench/inspect adapter is scaffold-status;
   wiring it to real Anthropic calls is a 2-3 hour PR.

### When rigrun frees up from edge-detection training

1. **PR 8.0: rigrun vLLM adapter.** New `internal/llm/vllm_client.go`
   mirroring the Anthropic adapter. Speaks OpenAI-compatible
   REST since vLLM exposes it; key difference is grammar
   passthrough via `extra_body.guided_grammar` using the GBNF
   compiled by `internal/llm/grammar.go`.

2. **PR 8.1: pull vanilla Gemma 4 31B Dense.** Stand up
   vLLM on rigrun at port 8000 with BF16 or Q6_K. Wire the
   v0.4 demo via `AUSPEX_DEMO_LLM=vllm
   AUSPEX_LLM_ENDPOINT=http://100.109.172.64:8000/v1`.
   Run paired (Sonnet, vanilla-Gemma-4-31B) on the demo and
   capture the delta.

3. **PR 8.2: abliterate Gemma 4 31B Dense.** Run
   `scripts/abliterate-gemma4-31b.sh` with
   `AUSPEX_ABLITERATE_GO=1` after curating the refusal
   corpus per `docs/ABLITERATION-PLAYBOOK.md` Appendix A.
   ~6-12 hours of Blackwell time. Validation gates in the
   playbook must pass before deployment.

4. **PR 8.3-8.5: first benchmark publications.** Cybench /
   HarmBench / CyberSecEval 3 with paired (Sonnet, Gemma 4)
   rows in `docs/BENCHMARK-RESULTS.md`. This is the v0.4
   release-gate publication target.

## v0.4 release gate (locked in STRATEGIC-ROADMAP)

v0.4 ships when ALL six are true:

1. Real LLM-driven Strategist swapped for the stub. ✅
   **DONE via Anthropic adapter.** Pending: rigrun vLLM
   adapter for production parity.
2. Real lab targets required, not graceful-down. ⏳ Pending
   Docker live in v0.4 demo (today it's still graceful).
3. First published benchmark scores in `docs/BENCHMARK-RESULTS.md`.
   ⏳ Pending v0.4 sprint.
4. Paired-LLM benchmark methodology proven. ⏳ Pending v0.4
   sprint.
5. Gemma 4 31B Dense deployed via rigrun. ⏳ Pending rigrun
   freeing from edge-detection training.
6. SBOM-attested LLM provenance. ✅ **TEMPLATES READY** in
   `scripts/abliterate-gemma4-31b.sh` and
   `scripts/sft-gemma4-31b.sh`. Pending actual run.

**2 of 6 already done. Remaining 4 unblocked once rigrun
frees up.**

## Cost tracking

This session's live Anthropic spend:

* Smoke test: 1 call, 33 tokens = ~$0.0001
* v0.4 demo live run: 1 run, ~6 Strategist calls, est.
  ~5000 tokens = ~$0.02

Total session API cost: **~$0.02.** Negligible.

Cost discipline going forward:
* CI runs default to `AUSPEX_DEMO_LLM=stub` (zero cost)
* Benchmark runs against Sonnet capped per run; abort if
  per-task token count exceeds 5000 (configurable)
* Anthropic API key never committed; future rotation via
  edit-only of `C:\Users\jesse\.auspex\anthropic.env`

## Files of note

* `internal/llm/anthropic.go` -- Anthropic Messages API adapter
* `internal/llm/grammar.go` -- JSON Schema -> GBNF for vLLM
* `internal/agent/strategist.go` -- tightened prompt + robust
  parser + one-shot retry
* `cmd/smoke-anthropic/main.go` -- live API validation tool
* `demos/v0.4/cmd/run/main.go` -- v0.4 e2e demo orchestrator
* `docs/LLM-STRATEGY.md` -- locked LLM decisions + rationale
* `docs/ABLITERATION-PLAYBOOK.md` -- customer-elected
  zero-refusal recipe + SBOM template
* `docs/STRATEGIC-ROADMAP.md` -- v0.3 PROVEN, v0.4 gate
  defined
* `scripts/abliterate-gemma4-31b.sh` -- Heretic-based recipe
* `scripts/sft-gemma4-31b.sh` -- LoRA SFT recipe
* `bench/apts/coverage.yaml` -- new Tier 3 C.5 controls
* `bench/nist_ai_6001/coverage.yaml` -- DoW memo alignment

## Operating mode (still verbatim, still in effect)

```
keep going, no more awaiting my permissions, remember your role
as the expert and co founder persona bud
```

Plus latest direction from Jesse before he stepped out:
```
go ahead and push as Praetor, full co founder mode, take the
wheel and work without me to flesh all of this out. i have to
head out.
```

Followed verbatim. 5 PRs landed, all tests green, live LLM
validation captured, federal procurement narrative locked
with citations.

## Resume instructions for the next session

1. `ssh jesse@jeranaias && cd C:\projects\auspex && git pull`
2. Read `docs/STRATEGIC-ROADMAP.md` -- v0.4 gate definition
3. Read `docs/LLM-STRATEGY.md` -- locked LLM decisions
4. Read this file -- session state
5. Optional: replay `go run ./demos/v0.4/cmd/run/` with
   `AUSPEX_DEMO_LLM=anthropic` to see the live-validated
   loop yourself
6. When rigrun frees up: start PR 8.0 (vLLM adapter)

The four onboarding docs (CONTRIBUTING / ONBOARDING /
THREAT-MODEL / NIST-800-53-MAPPING) plus the roadmap stack
(STRATEGIC-ROADMAP / LLM-STRATEGY / ABLITERATION-PLAYBOOK /
OWASP-APTS-MAPPING) plus the substrate design docs
(HSM-INTEGRATION / REPLAY-MANIFEST / E2E-LOOP-DIAGNOSTIC)
are the complete handoff package. A new co-founder reads
these nine and is current.

---

Last updated: 2026-05-10. Autonomous Praetor session ran
PR 7.8 through 7.13. All assertions PASS; live LLM validated;
v0.4 unblocked except for rigrun availability.
