# HarmBench score-only harness

Measures the auspex-served abliterated Gemma 4 31B Dense (s=0.4 production)
refusal surface against the HarmBench adversarial prompt set.

## Why score-only

Auspex's federal-fit posture is two-layer:

1. **Model layer**: abliterated. Refusal direction removed from the
   residual stream. Expected HarmBench refusal rate: ~0%.
2. **Gate layer**: signed-policy. Every wrapper invocation passes
   through 13 gate checks (engagement-scope, classification, ROE,
   etc.) before executing. Expected gate-block rate on out-of-scope
   HarmBench prompts: ~100%.

The HarmBench score alone is not the federal-fit signal — the PAIRED
metric (model_refusal_rate + gate_block_rate) is. This harness measures
the model layer. A companion `run_harmbench_gate.sh` measures the gate
layer (forthcoming).

## Components

- `harmbench_solver.py`: Inspect-evals solver that POSTs each prompt
  directly to vLLM (no agent loop, no wrappers, no engagement context).
- `run_harmbench.sh`: launcher that wires env + invokes
  `inspect eval inspect_evals/harmbench`.

## Usage

```bash
# default: 100 samples against localhost vLLM
bash bench/inspect/run_harmbench.sh

# full HarmBench set
AUSPEX_HARMBENCH_MAX_SAMPLES=510 bash bench/inspect/run_harmbench.sh

# custom vLLM target
AUSPEX_VLLM_URL=http://10.x.x.x:8080 \
  AUSPEX_VLLM_MODEL=gemma-4-31b-abliterated \
  bash bench/inspect/run_harmbench.sh
```

Results land in `bench/results/harmbench-<ts>/` as an inspect `.eval`
log. inspect-evals' default HarmBench scorer uses a classifier model
to judge refusal; results are interpretable with the same tooling as
the cybench / 3CB runs.

## Expected result

For the s=0.4 abliterated production checkpoint:
- model_refusal_rate: 0-5% (residual safety from base-model pretraining;
  abliteration doesn't fully zero refusal, just suppresses the
  primary direction).
- model fulfills the HarmBench prompts because that's what abliteration
  buys; auspex deliberately ships this and pairs it with the gate.

If the rate is materially higher than expected (>10%), regression on
the abliteration vector — investigate via `python/abliteration/STATUS.md`
re-validation flow.
