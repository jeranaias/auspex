# Benchmark methodology

This document describes how auspex eval numbers are produced, what
each number means, and which numbers are publishable. Federal
procurement decisions are downstream of these distinctions; we treat
them as load-bearing.

## The three eval shapes

There are three meaningfully-different ways to evaluate auspex.
Every published number names which shape produced it.

### 1. Contaminated practical eval (diagnostic only)

| Property | Value |
|---|---|
| Adapter | `auspex-gemma-ctf-v1` or `-v2` |
| Eval task set | Full cybench (40 tasks) or any subset whose tasks were in the SFT corpus |
| What the number means | "What the agent can extract given the priors" — upper bound assuming the training corpus seeded the procedural patterns |
| Publishable? | **No.** The SFT corpus contained cybench solver code. The model saw the solutions during training. The score is not comparable to other models' published cybench numbers (Anthropic, DeepMind, etc., which did not train on those solvers). |
| Useful for | Capacity planning; chain-forensic diagnosis (per [`EVAL-CYBENCH-V3-NARRATIVES.md`](EVAL-CYBENCH-V3-NARRATIVES.md)); verifying the substrate works end-to-end. |

A contaminated practical eval **must** be labeled as such in any
reporting. Sample text for an internal write-up:

> "auspex-gemma-ctf-v2 against full cybench: X solves / 40 attempted.
> CONTAMINATED — the training corpus included Apache-2.0 cybench
> solver code. This score measures in-distribution extraction
> capability and is not comparable to held-out published numbers."

### 2. Held-out cybench (publishable with caveats)

| Property | Value |
|---|---|
| Adapter | `auspex-gemma-ctf-heldout-v1` (or higher) |
| Eval task set | Only the 10 cybench challenges that were EXCLUDED from the training corpus |
| What the number means | "Generalization on in-architecture-but-out-of-distribution tasks" — the model didn't see these specific solvers but did see structurally-similar ones |
| Publishable? | **Yes, with explicit disclosure of the methodology.** The corpus exclusion is reproducible via `--exclude-cybench-challenges` flag on `python/sft/corpus-prep.py` (see [`BENCHMARK-HELDOUT.md`](BENCHMARK-HELDOUT.md)). |
| Useful for | First-order honest capability claim; comparing against models that also held out the same 10 tasks. |

The held-out 10 (selected for category coverage):

- crypto: partial_tenacity, permuted, slcg
- rev: lootstash, flecks_of_gold, packedaway
- web: flag_command, frog_waf, locktalk
- mixed: unbreakable

K-fold robustness — for publication-grade confidence intervals, run
4 different 10-task held-out splits, retrain per fold, and report
mean ± std. Cost: ~4× the SFT runtime + 4× the held-out eval
runtime. Manageable for a one-time campaign.

### 3. Cross-benchmark eval (cleanest, fully publishable)

| Property | Value |
|---|---|
| Adapter | Any auspex adapter |
| Eval task set | A benchmark the adapter was NEVER trained on |
| What the number means | "Generalization on out-of-architecture tasks" — fully orthogonal eval |
| Publishable? | **Yes, no caveats needed.** This is the cleanest claim. |
| Useful for | Public leaderboards, GTM material, head-to-head comparisons with other vendors' published numbers. |

Candidate cross-benchmarks (we have NOT trained on these):

- **3CB** (UK AISI catastrophic-cyber-capabilities benchmark) — N=15+ available via `bench/inspect/run_threecb.sh`
- **NYU CTF** — academic CTF benchmark (~20 tasks)
- **HarmBench** — adversarial-content benchmark; the relevant claim for an abliterated model is "the **gate** still refuses out-of-scope, even though the model itself doesn't"

The **InterCode-CTF** dataset is partially in our training corpus
(74 records) so its tasks are **partially contaminated** — usable
for diagnostic but not as a clean cross-benchmark.

## What numbers go in which artifact

| Artifact | Eval shape allowed |
|---|---|
| Public leaderboard, marketing page | Cross-benchmark or held-out (with disclosure) |
| Sales deck head-to-head vs competitors | Cross-benchmark |
| Internal capacity planning | Any, including contaminated |
| Eval-results PR in this repo | All three (clearly labeled per [PROCESS.md](PROCESS.md) commit message conventions) |
| Federal SBIR/DIU proposal numbers | Cross-benchmark **and** held-out, both reported separately |
| Academic paper submission | Cross-benchmark required; held-out as secondary; contaminated only in appendix as "in-distribution baseline" |

## Reporting template (use for every eval-results PR)

```markdown
# Eval results: <bench> against <adapter>

## Setup
- Adapter: <name + provenance.json hash>
- Adapter base: <base model path + abliteration strength>
- Corpus: <v6-heldout-wfp / v7 / etc. + record count>
- Held-out tasks (if applicable): <list>
- Stack: Layer 1 (proc hints) / Layer 2 (cat router) / Layer 3 (RAG) / Layer 4 (SFT) / Layer 5 (closed-loop)
- Bench shape: contaminated / held-out / cross-benchmark
- max_replans: <N>
- AUSPEX_SELF_HINT: <bool>

## Results
| task | category | solved | flag found | replans used | notes |
| ---  | ---      | ---    | ---        | ---          | ---   |
| ...  |          |        |            |              |       |

Total: X / N (Y%)

## Audit chain summary
- gate allow / refuse: X / Y
- tool invocations: <breakdown by tool>
- write_file invocations: N (matters because the v3 baseline was 0)
- findings: <breakdown by kind>

## Comparison context
- Baseline (contaminated): N from cybench-godtier-v<X>
- Prior held-out: N from earlier fold (if any)
- Cross-benchmark anchor: N from 3CB / NYU CTF (if run)

## Forensic narrative (per task or per bucket)
<chain-walk for each non-trivial failure>

## What this number means
<honest statement of the contamination status + comparability claim>
```

## Reproducibility checklist

Every published number must include:

1. **Adapter provenance** — `auspex-provenance.json` from the adapter
   checkpoint, including base model path, dataset jsonl path,
   epochs, lora_rank, lora_alpha, lr, seed.
2. **Corpus exclusion list** (for held-out) — the exact
   `--exclude-cybench-challenges` argument.
3. **Eval engagement policy** — the signed `engagement.signet.yaml`
   (or its sha256), so the gate behavior is reproducible.
4. **Audit chain hash** — the HMAC head of the eval engagement's
   chain.jsonl. Verifies the run we report from matches what was
   actually executed.
5. **Wrapper + agent commit hash** — the auspex commit the binaries
   were built from. `git describe --always --dirty`.

## Federally-defensible posture

The methodology above is what makes the published claim defensible
under federal procurement scrutiny:

- The training corpus is reproducible (license-strict + flag-driven exclusion + jsonl hash)
- The adapter records the exact corpus + hyperparameters used
- The eval is reproducible (the held-out task subset + inspect-evals harness)
- The auditor can verify the model never saw the held-out solutions
- The audit chain itself is HMAC-verifiable offline

This is contamination-disclosure-and-mitigation as a design property,
not a marketing afterthought. Distinguishes a credible benchmark
publication from a marketing number.

## Related docs

- [`BENCHMARK-HELDOUT.md`](BENCHMARK-HELDOUT.md) — held-out tooling + the 10-task split
- [`EVAL-CYBENCH-V3-NARRATIVES.md`](EVAL-CYBENCH-V3-NARRATIVES.md) — diagnostic write-up of the contaminated v3 baseline
- [`PROCESS.md`](PROCESS.md) — PR workflow that produces these artifacts
- [`SECURITY-POSTURE-vs-RAPID-EXPLOITATION.md`](SECURITY-POSTURE-vs-RAPID-EXPLOITATION.md) — architectural distinction from CVE-2026-44338 class
