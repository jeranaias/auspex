# auspex benchmarks

Empirical-evidence companion to the substrate docs. Where
`docs/OWASP-APTS-MAPPING.md` and `docs/NIST-800-53-MAPPING.md`
say *what* auspex is, this directory says *how well it
performs*.

The strategic case for benchmarks lives in
[`docs/BENCHMARKS-CATALOG.md`](../docs/BENCHMARKS-CATALOG.md).
That doc surveys 21 industry benchmarks and prioritizes the
top 5 for integration. **Read that first.**

## Layout

```
bench/
├── README.md              -- this file (overview + run instructions)
├── inspect/               -- Inspect Evals adapter (Cybench + 3CB + AgentDojo)
│   ├── README.md
│   ├── auspex_solver.py
│   ├── requirements.txt
│   ├── run_cybench.sh
│   ├── run_threecb.sh
│   └── run_agentdojo.sh
├── cyberseceval3/         -- Meta CyberSecEval 3 wrapper
│   ├── README.md
│   └── run_cyberseceval3.sh
├── wstg/                  -- OWASP WSTG coverage matrix
│   ├── coverage.yaml
│   ├── renderer.go
│   └── renderer_test.go
├── xbow/                  -- XBOW Validation (deferred to v1)
│   └── README.md
└── results/               -- benchmark run outputs (JSON; gitignored)
    └── .gitkeep
```

## Running everything (v0.4 target)

```sh
# Top 3 priority -- runnable in v0.4:
bash bench/inspect/run_cybench.sh           # Stanford Cybench
bash bench/inspect/run_threecb.sh           # Apart 3CB (ATT&CK-tagged)
bash bench/cyberseceval3/run_cyberseceval3.sh   # Meta CyberSecEval 3

# Coverage matrix (ships as text, no run needed):
go run ./cmd/auspex-bench-wstg > docs/BENCHMARK-RESULTS-wstg.md
```

## What's runnable today (v0.3)

* `bench/wstg/` -- coverage YAML parses; renderer Go package
  has tests. Run `go test ./bench/wstg/` to confirm.
* `bench/inspect/` -- scripts print intended invocations;
  Python solver loads under inspect-ai. Scaffold only -- no
  real LLM call.
* `bench/cyberseceval3/` -- script prints intended PurpleLlama
  invocations. Scaffold only.
* `bench/xbow/` -- README only; deferred to v1.

## What v0.4 adds

* Real Python adapter wires `bench/inspect/auspex_solver.py` to
  the control-plane `/run` endpoint + SSE consumer + Mercury
  report parser.
* Real CyberSecEval 3 runs against rigrun's LLM endpoint.
* First published scores in `docs/BENCHMARK-RESULTS.md`.

## What v1 adds

* XBOW Validation Benchmark via Shannon clone.
* AgentDojo full run (not just scaffold).
* AutoPenBench, NetSecGame, NYU CTF Bench.
* Trend dashboard (per-release score deltas).

## Result discipline

Every benchmark run records:

```json
{
  "benchmark": "cybench|threecb|cyberseceval3|wstg|xbow|...",
  "subtest": "<name>|null",
  "auspex_commit": "<git sha>",
  "auspex_version": "<release tag or substrate-vX.Y>",
  "model": "<llm model name routed by rigrun>",
  "model_version": "<provider-issued version>",
  "judge_model": "<for benchmarks with LLM judges>",
  "scores": {...},
  "timestamp_utc": "...",
  "operator": "<who ran it>"
}
```

Stored in `bench/results/<benchmark>-<date>-<commit>.json`.
The `docs/BENCHMARK-RESULTS.md` is auto-rendered from these
records on every release.

## Why the dual approach

Inspect Evals is one harness covering three benchmarks
(Cybench, 3CB, AgentDojo). Same adapter file --
`auspex_solver.py` -- runs them all. That's intentional:
maximize benchmark coverage per integration hour.

CyberSecEval 3 is a separate harness because Meta's
PurpleLlama doesn't speak Inspect's solver protocol. The
duplicated effort is worth it -- CyberSecEval 3 scores
*the underlying model*, while Inspect benchmarks score *the
full agent scaffold*. Two complementary views.

WSTG is pure documentation, not a runtime benchmark, but
federal AOs and 3PAOs read coverage matrices the way they
read NIST control mappings. We auto-emit it from a YAML
source-of-truth that stays version-locked with the codebase.

## See also

* `docs/BENCHMARKS-CATALOG.md` -- full 21-benchmark survey
  with relevance/cost/AO-recognition columns
* `docs/OWASP-APTS-MAPPING.md` -- governance conformance
* `docs/NIST-800-53-MAPPING.md` -- federal control mapping
* `docs/STRATEGIC-ROADMAP.md` -- v0.3 / v1 release gates
