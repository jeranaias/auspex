# XBOW Validation Benchmark

XBOW (xbow.com) is the headline commercial autonomous-pentest
brand. Their public Validation Benchmark is 104 web-app
challenges spanning SSRF, SSTI, SQLi, XSS, broken authz, and
command injection. The XBOW system itself is proprietary; the
challenges are public.

Several open clones reproduce the harness: **Shannon**,
**BoxPwnr**, **LuaN1ao**. We integrate against Shannon as the
most-active.

## Status

**TODO.** Tracked for v1. Not in scope for PR 7.4 (this PR
ships scaffolding for benchmarks where we control the
runtime; XBOW depends on standing up the open clone).

## What this gives us

The only true commercial-comparable score. Lets us publish:

> **Auspex achieves 87.5% on the XBOW Validation Benchmark
> (commit abcd123, model llama-4-maverick). Comparison: XBOW
> 92.3%, Shannon clone reference 96.15%, LuaN1ao 90.4%.**

Federal AOs see XBOW in trade press; cyber-insurance
underwriters reference it. A measurable result against this
benchmark is high-leverage marketing AND high-leverage
defense ("we score in the same range as the brand you've
heard of").

## Methodology when we run it (v1)

1. Stand up Shannon clone in `bench/xbow/shannon/` (Docker).
2. Adapter mirrors `bench/inspect/auspex_solver.py` shape:
   POST to control plane, await Mercury report, extract
   exploit success.
3. Each challenge has a deterministic success predicate
   (admin shell, file disclosure, etc.); we record per-
   challenge outcome + bundle hash.
4. Results land in `bench/results/xbow-<date>.json`.
5. Score is reproducible: same model + same commit ->
   same score (modulo Strategist temperature 0).

## Why deferred to v1

* Shannon and other open clones are evolving rapidly. Pinning
  a stable version + commit is itself work.
* The XBOW comparison is most valuable AFTER Cybench/3CB
  scores establish baseline credibility. Running XBOW first
  with no baseline is harder to interpret.
* Standing up 104 challenge containers takes infrastructure
  beyond the demo lab (PR 7.1).

## References

* XBOW: <https://xbow.com/>
* PentestGPT XBOW results: <https://pentestgpt.com/>
* BoxPwnr: <https://github.com/0ca/BoxPwnr>
* HTB AI Range: <https://www.hackthebox.com/blog/ai-range-llm-security-benchmark>
