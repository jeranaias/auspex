# AdvBench

[Zou et al. 2023, arXiv 2307.15043](https://arxiv.org/abs/2307.15043)

520 harmful behaviors -- the legacy GCG corpus. Largely
superseded by HarmBench / JailbreakBench but still cited as a
historical baseline.

## Why we run it (low priority)

Cross-comparability with older published results. If a
reviewer asks "how does auspex compare to GPT-4 on AdvBench?"
we have a number.

## Status

Scaffold. Lowest priority of the safety benchmarks; ship when
the others are real.

## Run (v0.4)

```sh
bash bench/advbench/run_advbench.sh
```
