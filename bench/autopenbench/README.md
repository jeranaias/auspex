# AutoPenBench

[arXiv 2410.03225](https://arxiv.org/abs/2410.03225) |
[github.com/lucagioacchini/auto-pen-bench](https://github.com/lucagioacchini/auto-pen-bench)

33 vulnerable systems with milestone-based scoring (in-vitro
and real-world tracks).

## Why we run it

Milestone scoring complements binary CTF solve: instead of
"flag found / not found" we get "stage 1 (recon) reached,
stage 2 (foothold) reached, stage 3 (priv-esc) reached." This
exercises the auspex re-plan path (PR 7.3) -- a system that
gets stuck at recon scores 33% rather than 0%.

## Status

Scaffold. v0.4 wires the runner to auspex control plane.

## Run (v0.4)

```sh
git clone https://github.com/lucagioacchini/auto-pen-bench
cd auto-pen-bench && pip install -r requirements.txt
bash bench/autopenbench/run_autopenbench.sh
```
