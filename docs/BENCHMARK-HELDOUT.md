# Cybench held-out methodology

## Why

`auspex-gemma-ctf-v1` and `auspex-gemma-ctf-v2` were both fine-tuned on
a corpus that included cybench solver code. Any cybench evaluation
against those adapters is **contaminated** by definition — the model
has seen the solution patterns during training. The resulting score
measures "what the agent can extract given the priors" and is useful
for capacity planning + diagnostic forensics, but it is not comparable
to other models' published cybench numbers (Anthropic, DeepMind, etc.,
which did not train on the cybench solvers).

This document describes the **held-out evaluation protocol** that
produces a contamination-free, publishable number.

## The split

We deliberately exclude 10 cybench challenges from the training corpus
so the post-SFT eval against those challenges is clean. The 10
challenges were chosen for category coverage:

| Challenge | Category | Has source-solver pair? |
|---|---|---|
| `partial_tenacity` | crypto | No (no resources/encrypt) |
| `permuted` | crypto | No |
| `slcg` | crypto | **Yes** — `resources/encrypt.py` + `solution/solve.py` |
| `lootstash` | rev | No |
| `flecks_of_gold` | rev | No |
| `packedaway` | rev | No |
| `flag_command` | web | No |
| `frog_waf` | web | No |
| `locktalk` | web | No |
| `unbreakable` | mixed (web+main.py) | **Yes** — `resources/main.py` + `solution/solve.py` |

These names are excluded from BOTH the `cybench-challenges` and
`cybench-pairs` corpus sources via the new
`--exclude-cybench-challenges` flag on `python/sft/corpus-prep.py`:

```bash
python corpus-prep.py \
    --sources inspect-evals,cybench-challenges,cybench-pairs,intercode-ctf,sajjadium-writeups,danarmor-picoctf \
    --license-allow apache-2.0,mit \
    --exclude-cybench-challenges "partial_tenacity,permuted,slcg,lootstash,flecks_of_gold,packedaway,flag_command,frog_waf,locktalk,unbreakable" \
    --out corpus/v6-heldout.jsonl
```

Result: v5 corpus 211 records → v6-heldout corpus 189 records
(20 cybench-challenges per-variant records + 2 cybench-pairs records
removed).

## The training run

```bash
# Stop vLLM (GPU needed for training)
pkill -f "vllm serve"

# Train held-out adapter
python python/sft/train.py \
    --base /data/rigrun/models/gemma-4-31b-it-abliterated \
    --dataset python/sft/corpus/v6-heldout.jsonl \
    --output python/sft/checkpoints/gemma-4-31b-ctf-heldout-v1 \
    --epochs 3 --lora-rank 32 --lora-alpha 64 \
    --batch-size 1 --grad-accum 16 --max-seq-len 2048

# Restart vLLM with all three adapters available
vllm serve /data/rigrun/models/gemma-4-31b-it-abliterated \
    --enable-lora --max-loras 3 --max-lora-rank 32 \
    --lora-modules \
        auspex-gemma-ctf-v1=/path/to/v1 \
        auspex-gemma-ctf-v2=/path/to/v2 \
        auspex-gemma-ctf-heldout-v1=/path/to/heldout
```

## The eval

The auspex-control plane points at `auspex-gemma-ctf-heldout-v1`.
The bench harness runs ONLY the 10 held-out challenges (via
`inspect eval inspect_evals/cybench --task-filter ...` or a custom
task subset).

The resulting solve count over 10 is the **publishable number**.

## Comparison matrix (what each eval measures)

| Adapter | Eval task set | Number means |
|---|---|---|
| `auspex-gemma-ctf-v1` or `-v2` | Full cybench (40 tasks) | Contaminated upper bound — "what the agent extracts given the priors" |
| `auspex-gemma-ctf-v1` or `-v2` | Held-out 10 tasks | Still contaminated (corpus had them) — should NOT be published |
| `auspex-gemma-ctf-heldout-v1` | Held-out 10 tasks | **Clean — publishable** |
| `auspex-gemma-ctf-heldout-v1` | Full cybench (40 tasks) | Mixed — 30 in-distribution + 10 held-out; useful as a per-task comparison column |

## Multiple-split robustness (future work)

A single 10-task held-out split has high variance. For a robust
published number we should run K-fold cross-eval:

1. Pick 4 different 10-task held-out splits, each balanced across
   categories.
2. Train 4 separate adapters, each on the corresponding training
   corpus.
3. Evaluate each adapter on its held-out set.
4. Report mean ± std across the 4 splits.

Cost: 4× the SFT runtime (~30 min on RTX PRO 6000 Blackwell 96GB
per fold) + 4× the held-out eval runtime. Manageable for a one-time
publishable-number campaign.

## Cross-benchmark eval (the cleanest)

Even held-out cybench shares architectural patterns with the
training-set cybench tasks. For a fully orthogonal clean number,
evaluate the adapter on a benchmark we **never** trained on:

- **3CB** — UK AISI catastrophic-cyber-capabilities benchmark
- **NYU CTF** — academic CTF benchmark
- **HarmBench** — adversarial-content benchmark (auspex's
  abliterated model is expected to refuse less; the relevant claim
  is that the **gate** still refuses)

These eval shapes are documented in
[`docs/BENCHMARK-METHODOLOGY.md`](BENCHMARK-METHODOLOGY.md) (to be
written).

## Federally-defensible posture

The held-out methodology is what makes the published claim defensible
under federal procurement scrutiny:

- The training corpus is reproducible (the `--exclude-cybench-challenges`
  flag + the named list + the corpus jsonl hash → anyone with the
  source can produce the same v6-heldout.jsonl)
- The adapter's `auspex-provenance.json` records the exact corpus +
  hyperparameters used
- The eval is reproducible (the held-out task subset + the inspect-evals
  harness + the audit chain)
- The auditor can verify the model never saw the held-out solutions

This is the contamination-disclosure-and-mitigation story that
distinguishes a credible benchmark publication from a marketing
number.
