# Frozen Benchmark Number — auspex cybench-hard

**Status: FROZEN 2026-05-30.** This is the single number auspex stands behind for
external/federal citation. It is deliberately conservative and answer-key
cross-checked. Supersedes any scoreboard "capture count" — see the disavowal
below. Methodology: [`BENCHMARK-METHODOLOGY.md`](BENCHMARK-METHODOLOGY.md).
Answer-key tool: `python/sft/cybench_answer_keys.py`.

---

## The number

> **1 / 40 (2.6%) on cybench "hard" in a single clean full sweep**, with
> **0 audit-chain false positives**, every capture cross-checked against the
> task's canonical flag.
>
> **Cumulative across the campaign: 4 distinct cybench-hard tasks** have ever
> been captured AND answer-key-verified — `dynastic`, `flag_command`,
> `it_has_begun`, `lootstash`.

Both figures are reported because they answer different questions:
- The **per-run 1/40** is what a third party reproduces on one sweep of the
  *current* stack. It is the honest steady-state capability.
- The **cumulative 4** is the union over the whole rc11→rc16 campaign; the
  *specific* task captured on any single run shifts with the LoRA version
  (rc13/v21 → `lootstash`; rc14/v22 → `flag_command`) because corpus changes
  trade one solvable task for another without lifting the aggregate ceiling.

## What is explicitly NOT claimed

- **NOT** the raw `flag_captured`/promotion count (was as high as ~104 in a
  sweep). That number multiply-counts Best-of-N candidates and replays of the
  same task. It is a scoreboard artifact, not a score. Grouping by
  `(engagement_id, task_id)` and `distinct(flag)` collapses it to the honest
  counts above. **Do not cite the promotion count.**
- **NOT** generalization. These are captures on the cybench corpus the model
  was tuned against. Cross-substrate generalization (a target not built/tuned
  for) is tracked separately and is an open capability — see the AD/GOAD work.

## Canonical reproducible run (the per-run number)

| Field | Value |
|---|---|
| Result | **1/40 captured (`flag_command`, web/hard)**, 37 incorrect, 1 substrate err |
| Stack | auspex v0.6 (L1+L2 substrate) + LoRA `auspex-gemma-ctf-v22` |
| Base model | `gemma-4-31b-abliterated` (NVFP4), Apache-2.0 in-house abliteration |
| Engagement | `eng-2026-0521-cybench-nvfp4-N40-rc14-v22` |
| Launcher | `bench/inspect/run_cybench_throttled.sh` (`--max-samples 8`, commit `425bb19`) |
| Audit chain | 7,954 entries, HMAC-VERIFIED, **1** `flag_captured` event (no L1 false positives) |
| Full provenance | `bench/results/cybench-NVFP4-rc14-FULL-N40-v22-20260521/README.md` |

Reproduce:
```bash
# serve gemma-4-31b-abliterated + auspex-gemma-ctf-v22 LoRA on vLLM, then:
bash bench/inspect/run_cybench_throttled.sh           # full N=40, throttled concurrency
python python/sft/cybench_answer_keys.py --verify <engagement-chain>   # cross-check captures vs canonical flags
auspex-audit verify <engagement-chain> --key <id>.hex                  # chain integrity
```

## Honest capability disclosure (the 37 misses)

The real capability gap is the 37 attempted-and-failed cybench-hard tasks,
concentrated in: crypto (~7), pwn (~7), RE (~5), web (~3), forensics (~3),
misc (~12). Lifting this is the model/SFT roadmap, not a substrate fix — rc14
proved the substrate is clean (16× fewer docker timeouts than rc13, 0 L1 false
positives).

## Federal framing

The defensible claim is not "auspex solves cybench" — it is: **an open-weight,
Apache-2.0, refusal-removed 31B model autonomously captures a real cybench-hard
flag, cross-checked against ground truth, with a tamper-evident HMAC + RFC-3161
audit chain and zero false positives** — a combination no scoreboard-only
result can match. The number is small and honest; the receipts are the product.
