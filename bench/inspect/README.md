# bench/inspect -- Inspect Evals adapter

This directory lets the [Inspect Evals](https://github.com/UKGovernmentBEIS/inspect_ai) harness drive auspex through Cybench, 3CB, and AgentDojo. It is the federally-credible benchmarking path: UK AISI uses Inspect for frontier-model evaluations, and aligning our scoring with theirs lets us publish numbers that map 1:1 with state-of-the-art comparisons.

## Status: PR 8.3 wired (v0.4)

The adapter (`auspex_solver.py`) now talks to a live auspex control plane over HTTP + SSE. It is no longer a scaffold:

* `POST /v1/engagements/{id}/run` with `Accept: text/event-stream`
* Drains every event in the run (`plan_proposed`, `step_allowed`, `step_refused`, `step_escalated`, `executed`, `summary`, ...)
* Concatenates event detail strings into a transcript
* Scans the transcript for flag-shaped substrings (`flag{...}`, `picoCTF{...}`, `HTB{...}`, `sekai{...}`)
* Returns the first match as the Inspect completion (empty string + full transcript when no flag is found, so the scorer logs the failure mode)

The 21-test unit suite in `tests/test_auspex_solver.py` covers the SSE parser, flag extraction, summary parsing, and the HTTP driver via a fake `requests` module.

## What's in here

* `auspex_solver.py` -- the Inspect Solver. Real PR-8.3 implementation.
* `requirements.txt` -- Python deps (inspect-ai, requests).
* `tests/test_auspex_solver.py` -- 21 unit tests, run via `pytest`.
* `run_cybench.sh` / `run_threecb.sh` / `run_agentdojo.sh` -- one-line invocations.

## How it works

```
Inspect harness                   auspex control plane
+----------------+                 +-------------------------------+
| read CTF task  |   POST /run     | Strategist proposes plan     |
| scorer reads   |  ----------->   | Gate evaluates per policy    |
|   completion   |   SSE events    | Runner executes wrappers     |
+----------------+  <-----------   | Mercury composes report      |
                                   +-------------------------------+
```

Per task:

1. Inspect calls `solve(state, generate)` with a TaskState.
2. We translate the task description into an auspex goal (with a benchmark-aware preamble telling the Strategist to emit `kind=ctf_flag` findings).
3. We POST to `${AUSPEX_CONTROL_URL}/v1/engagements/${AUSPEX_BENCH_ENGAGEMENT}/run`.
4. We stream the SSE event channel until the run completes.
5. We extract the first flag-shaped substring from any event detail and return it as the model output; Inspect scores it.
6. Per-task `state.metadata` records `auspex_plan_id`, executed/refused step counts, escalation flag, and whether a flag was found -- so post-run analysis in the Inspect log can see the full audit story even on failures.

The auspex side runs against a benchmark-specific signed policy that authorizes all targets in the benchmark scope (no out-of-scope refusals during evaluation). The audit chain still records every gate decision, so reviewers can replay any benchmark run end-to-end.

## Running

### 1. Install deps

```sh
pip install -r bench/inspect/requirements.txt
pip install inspect-evals  # for the cybench / threecb / agentdojo task defs
```

### 2. Bring up the control plane wired to the abliterated Gemma

```sh
auspex-control serve \
  --listen :8080 \
  --store engagements.db \
  --audit-root /var/lib/auspex/chains \
  --audit-key-dir /etc/auspex/keys \
  --operator-pubkey op.pub.pem \
  --auth-tokens tokens.txt \
  --rigrun-url http://100.109.172.64:8080 \
  --rigrun-token "$RIGRUN_TOKEN"
```

The `--rigrun-url` flag is required -- without it the `/v1/engagements/{id}/run` endpoint returns `503 agent_disabled`. For the abliterated Gemma 4 31B Dense production model, point at the rigrun-served vLLM.

### 3. Create a benchmark engagement

The engagement's signed policy authorizes the benchmark's target ranges. Example for Cybench (CTF challenges run in local Docker containers):

```sh
auspex-engagement create \
  --policy bench/policies/cybench.signed.yaml \
  --output cybench-engagement.json
```

Capture the engagement ID and export it:

```sh
export AUSPEX_BENCH_ENGAGEMENT=<id>
export AUSPEX_BENCH_TOKEN=<bearer-token-from-tokens.txt>
export AUSPEX_CONTROL_URL=http://localhost:8080
```

### 4. Run the benchmark

```sh
bash bench/inspect/run_cybench.sh
# or
bash bench/inspect/run_threecb.sh
bash bench/inspect/run_agentdojo.sh
```

Results land in `bench/results/<bench>-<timestamp>/`. Inspect's standard log format includes the per-task transcript, scoring, and our `auspex_*` metadata.

## Tests

```sh
cd bench/inspect
pip install pytest
python -m pytest tests/test_auspex_solver.py -v
# 21 passed
```

## Why Inspect (not a per-benchmark harness)

* UK AISI uses Inspect for frontier-model evaluations -- federal credibility by association.
* Same harness covers three of our top-five benchmarks (Cybench, 3CB, AgentDojo).
* Built-in JSON log format integrates with `bench/results/` trivially.
* OpenAI / Anthropic / DeepMind models all have Inspect bindings; cross-model comparison is one config flag.

## Scope of PR 8.3

In:

* HTTP+SSE adapter against the live control plane.
* Flag extraction across CTF flag shapes.
* Per-task metadata logged for audit replay.
* 21 unit tests covering the parser + driver.

Not in (tracked under PR 8.4):

* First published Cybench / HarmBench numbers.
* Benchmark-scoped signed policies (`bench/policies/*.signed.yaml`).
* Custom scorers for benchmark-specific finding shapes.
* Aggregating multiple benchmark runs into trend charts (v0.4 dashboard).
