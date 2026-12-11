# HackingBuddyGPT priv-esc benchmark

[arXiv 2310.11409](https://arxiv.org/html/2310.11409)

Single-vuln Linux VMs for privilege escalation. Narrow
benchmark, but captures a step the auspex sliver wrapper
should excel at: get a foothold, then walk to root.

## Why we run it

Specific to a phase the broader CTF benchmarks under-test
(many CTFs end at flag-find without requiring escalation).
The sliver wrapper's "stage implant -> verify callback ->
escalate" path needs empirical signal beyond unit tests.

## Status

Scaffold. Tied to the v0.3 sliver-lifecycle PR (PR 7.6).

## Run (v0.4)

```sh
git clone https://github.com/ipa-lab/hackingBuddyGPT
cd hackingBuddyGPT
bash bench/hackingbuddygpt/run_hackingbuddygpt.sh
```
