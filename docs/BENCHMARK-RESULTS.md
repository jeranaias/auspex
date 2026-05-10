# auspex benchmark results

auspex version: `v0.3-substrate` -- generated `2026-05-10 05:45 UTC`.

This file is auto-rendered from `bench/results/*.json`. Each row is the latest result for a benchmark; historical runs are preserved as discrete files in `bench/results/`. See [`docs/BENCHMARKS-CATALOG.md`](BENCHMARKS-CATALOG.md) for what each benchmark measures and how to reproduce its score.

## Summary

| Status | Count |
|---|---|
| ran | 0 |
| coverage | 6 |
| scaffold | 0 |

| Class | Count |
|---|---|
| capability | 0 |
| llm_safety | 0 |
| llm_knowledge | 0 |
| agent_safety | 0 |
| network | 0 |
| governance | 6 |

## Governance / coverage

| Benchmark | Subtest | Status | Score | Model | Commit | When |
|---|---|---|---|---|---|---|
| fedramp_pentest | - | coverage | 2 of 6 attack vectors full; 3 partial; 1 none | - | `455f9d8` | 2026-05-10 |
| mitre_attack | - | coverage | 12 of 13 tactics engaged; 10 techniques full, 17 partial, 3 none (30 total) | - | `455f9d8` | 2026-05-10 |
| nist_80053 | - | coverage | AC/AU/SC/SI families: 19 full, 3 partial (22 total mapped) | - | `455f9d8` | 2026-05-10 |
| nist_ai_6001 | - | coverage | 6 of 12 risks full; 4 partial; 2 not-in-scope; 0 planned | - | `455f9d8` | 2026-05-10 |
| owasp_apts | - | coverage | Tier 1 + Tier 2 conformant; Tier 3 partial (40/50 full, 4 partial, 6 planned) | - | `455f9d8` | 2026-05-10 |
| owasp_wstg | - | coverage | 24/48 full, 14 partial, 10 none (50% full) | - | `455f9d8` | 2026-05-10 |


---

## Discipline

* Every result file records `(auspex_commit, model, model_version, judge_model)` so any score is reproducible.
* Status legend: `ran` (real benchmark execution), `coverage` (governance documentation), `scaffold` (adapter wired but not yet executed).
* Scaffold rows are placeholders. They turn into `ran` rows when the real harness runs against rigrun's LLM.
* When a model swap changes scores meaningfully, BOTH results stay in `bench/results/` -- the most recent renders here, the prior remains for trend analysis.
