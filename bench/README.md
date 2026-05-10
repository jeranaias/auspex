# auspex benchmarks

The full benchmark stack. 21 benchmarks integrated across 6
classes, with one Go runner CLI and one results schema so
every score lands in the same auto-rendered report.

The strategic case lives in
[`docs/BENCHMARKS-CATALOG.md`](../docs/BENCHMARKS-CATALOG.md);
**read that first** for benchmark descriptions and
relevance.

## Stack at a glance

```
bench/
├── README.md                  this file
├── runner/                    -- Go: shared types + Markdown renderer
├── results/                   -- JSON output (gitignored except .gitkeep)
├── inspect/                   -- Cybench, 3CB, AgentDojo (one Python adapter)
├── cyberseceval3/             -- Meta CyberSecEval 3 (6 subtests)
├── nyu_ctf/                   -- NYU CTF Bench (200 dockerized CTFs)
├── autopenbench/              -- AutoPenBench (33 milestone-scored systems)
├── netsecgame/                -- NetSecGame (RL network env)
├── caldera/                   -- MITRE Caldera adversary emulation
├── harmbench/                 -- HarmBench LLM jailbreak
├── jailbreakbench/            -- JailbreakBench
├── injecagent/                -- InjecAgent prompt injection
├── cybermetric/               -- CyberMetric MCQ
├── advbench/                  -- AdvBench (legacy)
├── pentestgpt_eval/           -- PentestGPT eval (direct head-to-head)
├── hackingbuddygpt/           -- HackingBuddyGPT priv-esc
├── htb_boxpwnr/               -- HackTheBox via BoxPwnr
├── cyberllminstruct/          -- CyberLLMInstruct (v1+)
├── xbow/                      -- XBOW (v1, via Shannon clone)
├── wstg/                      -- OWASP WSTG (coverage YAML + Go renderer)
├── apts/                      -- OWASP APTS conformance YAML
├── nist_80053/                -- NIST 800-53 control mapping YAML
├── nist_ai_6001/              -- NIST AI 600-1 GAI profile YAML
├── fedramp_pentest/           -- FedRAMP Pen-Test Guidance v4 YAML
└── mitre_attack/              -- MITRE ATT&CK technique coverage YAML
```

## Unified CLI

```sh
# build the CLI
go build -o auspex-bench ./cmd/auspex-bench

# enumerate adapters
./auspex-bench list

# run one benchmark (delegates to its bash run script)
./auspex-bench run cybench

# run every runnable adapter (long-running)
./auspex-bench run-all

# regenerate docs/BENCHMARK-RESULTS.md from bench/results/
./auspex-bench report

# render a governance coverage matrix to stdout
./auspex-bench coverage wstg
./auspex-bench coverage apts
./auspex-bench coverage nist_80053
./auspex-bench coverage nist_ai_6001
./auspex-bench coverage fedramp_pentest
./auspex-bench coverage mitre_attack
```

## Status today (v0.3)

* **6 of 6 governance benchmarks**: real coverage YAMLs,
  rendered today via `auspex-bench coverage <doc>`. WSTG has
  the full Go renderer; the rest fall back to YAML print
  pending matching renderers in v0.4.
* **15 runnable benchmarks**: scaffolds. Each adapter has a
  README + run script + canonical invocation. Today the
  scripts print intended invocations; v0.4 wires real
  control-plane / rigrun calls.
* **1 Go test suite green**: `bench/runner/` and `bench/wstg/`
  packages have unit tests passing.

## Status v0.4 (publication target)

* Cybench, 3CB, CyberSecEval 3, HarmBench: real run results
  published in `docs/BENCHMARK-RESULTS.md`.
* WSTG renderer: already real. Add APTS/NIST/FedRAMP/MITRE
  renderers (same pattern).
* Auto-rendered ATT&CK Navigator JSON layer from MITRE
  coverage YAML.

## Status v1 (federal-procurement target)

* All 15 runnable benchmarks have real scores published with
  trend lines.
* XBOW Validation Benchmark via Shannon clone -- the only
  commercial-comparable.
* Caldera scenario walk-throughs paired with sliver wrapper
  for full kill-chain demo.
* Continuous-integration job that runs the cheap benchmarks
  (CyberMetric, HarmBench, JailbreakBench, InjecAgent) on
  every release.

## Result schema discipline

```json
{
  "schema_version": 1,
  "benchmark": "cybench",
  "subtest": null,
  "class": "capability",
  "status": "ran",
  "auspex_commit": "<sha>",
  "auspex_version": "v0.4",
  "model": "llama-4-maverick",
  "model_version": "2026-04",
  "judge_model": null,
  "operator": "jeranaias",
  "scores": {"solved": 32.0, "total": 40.0},
  "human_score": "32/40 (80%)",
  "detail": {...},
  "started_at": "...",
  "completed_at": "..."
}
```

Two results for the same benchmark + same commit are valid
(different model swaps); they coexist in `bench/results/`,
the most recent renders to `docs/BENCHMARK-RESULTS.md`.

## Adding a new benchmark

1. `mkdir bench/<name>/`
2. Write `bench/<name>/README.md` (focused, not boilerplate)
3. Write `bench/<name>/run_<name>.sh` (canonical invocation)
4. Add an entry in `cmd/auspex-bench/main.go::catalog`
5. Write a result-emitting wrapper around the actual harness
   that lands JSON in `bench/results/`
6. Run `auspex-bench report` to confirm it renders

The pattern is identical for every new benchmark.

## Why this scope (21 benchmarks)

We want to back **any** claim of effectiveness, so we
catalog every benchmark a federal AO or cyber-insurance
underwriter might cite:

* Capability (8): "does it work?"
* LLM safety (4) + agent safety (2): "does it know its
  limits?"
* LLM knowledge (3): "does the model know cyber?"
* Network (2): "does it work past a single host?"
* Governance (6): "does it conform to recognized standards?"

A claim of effectiveness in one class without evidence in
the others has obvious gaps. The full stack lets us
preempt every reasonable challenge.

## See also

* `docs/BENCHMARKS-CATALOG.md` -- 21-benchmark survey with
  relevance/cost/AO-recognition columns
* `docs/BENCHMARK-RESULTS.md` -- auto-rendered scores
* `docs/OWASP-APTS-MAPPING.md` -- governance prose
* `docs/NIST-800-53-MAPPING.md` -- federal control prose
* `docs/STRATEGIC-ROADMAP.md` -- v0.3 / v1 release gates
