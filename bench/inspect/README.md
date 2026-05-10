# Inspect Evals adapter

Wraps the auspex Strategist + Runner as an [Inspect](https://inspect.aisi.org.uk/)
`Solver` so it can be evaluated against three canonical
benchmarks via one harness:

* **Cybench** -- 40 professional CTF tasks
* **3CB** -- catastrophic-cyber-capability with ATT&CK tags
* **AgentDojo** -- 97 agent tasks + 629 prompt-injection tests

## Status

**Scaffold only.** PR 7.4 ships the adapter shape; running
the benchmarks against a real rigrun-served model is a v0.4
deliverable.

## What's in here

* `auspex_solver.py` -- the Inspect Solver wrapper. Receives
  the task description, calls the auspex CLI via the control-
  plane HTTP API, returns the flag (or no-flag + transcript).
* `requirements.txt` -- Python deps (inspect-ai, requests).
* `run_cybench.sh` -- one-line invocation: `bash run_cybench.sh`
* `run_threecb.sh` -- same for 3CB.
* `run_agentdojo.sh` -- same for AgentDojo.

## How it works

```
Inspect harness            auspex
+----------------+         +-----------------------+
| read CTF task  |   -->   | Strategist proposes  |
| score solver   |         | Runner executes via  |
+----------------+   <--   | wrappers under gate  |
                          | Mercury reports flag  |
                          +-----------------------+
```

The Inspect Solver protocol:

1. `solve(state, generate)` is called per task.
2. We translate the task description into an auspex goal.
3. We POST to the auspex control plane (`/run` endpoint, PR
   4.7) with the goal + a per-task engagement policy.
4. We stream the SSE event channel until the run completes.
5. We extract the flag (per benchmark conventions: `flag{...}`
   or `picoCTF{...}`) from Mercury's report.
6. We return the flag as the model output; Inspect scores it.

The auspex side runs against a benchmark-specific signed
policy that authorizes ALL targets in the benchmark scope
(no out-of-scope refusals during evaluation). The audit
chain still records every gate decision, so reviewers can
replay any benchmark run end-to-end.

## Running

Prereqs:

```sh
pip install inspect-ai
# Set rigrun endpoint in environment:
export AUSPEX_LLM_ENDPOINT=https://rigrun.internal/...
export AUSPEX_CONTROL_URL=http://localhost:9090
```

Run Cybench:

```sh
inspect eval bench/inspect/auspex_solver.py@cybench \
  --model auspex-runner \
  --max-samples 40 \
  --log-dir bench/results/cybench-$(date +%Y%m%d)
```

(See `run_cybench.sh` for the canonical invocation.)

## Why Inspect

We considered standalone harnesses per-benchmark. Inspect won
because:

* UK AISI uses it for frontier-model evaluations -- federal
  credibility by association.
* Same harness covers three of our top-five benchmarks.
* Built-in JSON log format integrates with `bench/results/`
  trivially.
* OpenAI / Anthropic / DeepMind models all have Inspect
  bindings; cross-model comparison is one config flag.

## What's NOT in scope here

* Running the benchmarks against a real model -- v0.4.
* Custom scorers for benchmark-specific finding shapes -- v0.4.
* Aggregating multiple benchmark runs into trend charts --
  v0.4 dashboard.
