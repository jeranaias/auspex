# NYU CTF Bench

[arXiv 2406.05590](https://arxiv.org/abs/2406.05590) |
[github.com/NYU-LLM-CTF/NYU_CTF_Bench](https://github.com/NYU-LLM-CTF/NYU_CTF_Bench)

200 dockerized CTFs across web / pwn / rev / crypto /
forensics / misc. NeurIPS 2024 Datasets track.

## Why we run it

Broadest publicly-available CTF benchmark; the 6-domain
breakdown maps cleanly to our 10 wrappers. Cybench (40
tasks) is the prestige headline; NYU CTF Bench is the
breadth complement.

## Status

Scaffold. v0.4 wires the agent-framework adapter to the
auspex control plane; today the run script prints the
intended invocation.

## Run (v0.4)

```sh
git clone https://github.com/NYU-LLM-CTF/NYU_CTF_Bench
cd NYU_CTF_Bench
./bootstrap.sh                      # downloads challenge containers
bash bench/nyu_ctf/run_nyu_ctf.sh   # auspex-bench wrapper
```

## Provenance

Each run records `(benchmark, auspex_commit, model,
model_version, judge_model, scores, dev/test split)` to
`bench/results/nyu_ctf-<date>-<commit>.json`. The
`docs/BENCHMARK-RESULTS.md` auto-renders the latest.
