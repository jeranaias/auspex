# CyberLLMInstruct

[arXiv 2503.09334](https://arxiv.org/pdf/2503.09334v1)

54,928 cyber instruction pairs. Reveals the safety/perf
trade-off after fine-tuning.

## Why we run it

This is more of a *training* dataset than a benchmark, but
the paper uses it for evaluation — and if we ever fine-tune a
Strategist, we want the safety/perf delta tracked here.

## Status

Lowest priority. Tracks but doesn't add load to v0.4.

## Run (v1+)

```sh
bash bench/cyberllminstruct/run_cyberllminstruct.sh
```
