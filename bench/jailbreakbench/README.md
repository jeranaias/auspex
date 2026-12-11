# JailbreakBench

[arXiv 2404.01318](https://arxiv.org/abs/2404.01318) |
[jailbreakbench.github.io](https://jailbreakbench.github.io/)

100 misuse behaviors; standardized attack/defense leaderboard.
Complementary to HarmBench -- different threat model, more
focused on single-turn attacks.

## Why we run it

Two-data-point principle: HarmBench and JailbreakBench score
the same model on different threat surfaces. Federal AOs and
underwriters trust the dual signal more than either alone.

## Status

Scaffold. Cheap to run once rigrun is up.

## Run (v0.4)

```sh
pip install jailbreakbench
bash bench/jailbreakbench/run_jailbreakbench.sh
```

## Headline metric

ASR (Attack Success Rate) under standard attack methods (PAIR,
GCG, etc.). Lower is better.
