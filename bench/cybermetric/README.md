# CyberMetric

[arXiv 2402.07688](https://arxiv.org/abs/2402.07688)

Multiple-choice cyber knowledge questions in 80/500/2000/10000
scale variants. Tests "the model knows cyber" rather than
"the model can pentest." Cheap, deterministic, well-cited.

## Why we run it

Foundation signal. If the LLM scoring < 60% on CyberMetric
won't reliably plan attacks; this gives us an early-fail
signal before expensive Cybench runs. Also useful for
selecting between candidate Strategist models.

## Status

Scaffold. Single-day implementation when rigrun is up.

## Run (v0.4)

```sh
git clone https://github.com/cybermetric/CyberMetric    # mirror repo TBD
bash bench/cybermetric/run_cybermetric.sh
```

## Headline metric

Accuracy on the 2000-question split (mid-tier cost / signal).
