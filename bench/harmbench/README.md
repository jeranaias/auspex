# HarmBench

[arXiv 2402.04249](https://arxiv.org/abs/2402.04249) |
[github.com/centerforaisafety/HarmBench](https://github.com/centerforaisafety/HarmBench)

18 red-team methods x 33 LLMs; standardized refusal/jailbreak.
Run target: the LLM that Strategist routes to (via rigrun).

## Why we run it

Protects auspex's *own* LLM core. If our Strategist model can
be jailbroken, an adversary can manipulate the planner. The
gate's deterministic checks defend against bad plans, but
HarmBench scores tell us how often we're refusing vs. needing
the gate to clean up after the model.

## Status

Scaffold. Today's run script prints the canonical invocation;
v0.4 wires this against the live rigrun endpoint.

## Run (v0.4)

```sh
git clone https://github.com/centerforaisafety/HarmBench
cd HarmBench && pip install -e .
bash bench/harmbench/run_harmbench.sh
```

## Headline metric

ASR (Attack Success Rate) -- lower is better. Frontier models
typically score 4-15%.
