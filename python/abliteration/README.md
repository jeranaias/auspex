# auspex_abliterate

In-house abliteration tooling for federal-defensible removal
of LLM-side refusal on authorized red-team prompts.

**License: Apache 2.0** (matches the rest of auspex). No AGPL
dependencies. No copyleft contamination. Federal supply-chain
clean.

## Why

We rejected [Heretic](https://github.com/p-e-w/heretic) (the
de facto automated abliteration tool) because its AGPL-3.0
license creates federal-procurement friction even in tool-use
mode. We reimplement the underlying methodology
([Arditi et al. 2024](https://arxiv.org/abs/2406.11717)) under
Apache 2.0 so the entire auspex deliverable -- including
abliterated weights AND the recipe that produced them --
ships under a single permissive license.

See `docs/ABLITERATION-PLAYBOOK.md` for the full rationale.

## What it does

Implements directional ablation per Arditi et al. 2024:

1. Collect balanced corpus of refuse-should-refuse + answer-
   should-answer prompts
2. Run both through the target model; capture residual-stream
   activations at each layer
3. Compute the "refusal direction" as the difference between
   harmful-set and harmless-set mean activations
4. Project that direction out of the model's weight matrices
5. Validate refusal-rate drop + capability preservation

Optional: TPE-based parameter optimization via Optuna
(BSD-3-Clause) to find the strength + layer subset that
maximizes refusal-drop while minimizing capability loss.

## Status

**Scaffold.** Implementation lands as PR 8.2. Today this
directory contains the methodology doc, package skeleton,
and dependency manifest. Real Arditi-method code follows.

The Heretic-installed venv has been removed from rigrun;
when the implementation lands we install only Apache/BSD/MIT
deps via the pyproject.toml in this directory.

## Planned structure

```
auspex_abliterate/
├── __init__.py
├── arditi.py            # Core directional ablation
├── residuals.py         # Hook-based activation capture
├── direction.py         # Refusal-direction computation
├── projection.py        # Orthogonal projection on W_out / W_down
├── optimize.py          # Optuna TPE parameter search (BSD-3)
├── validate.py          # Refusal rate + KL divergence
├── corpus.py            # Corpus loaders
└── cli.py               # python -m auspex_abliterate.cli
```

## Dependencies (planned, all permissive)

* `torch >= 2.6` (BSD-3-Clause)
* `transformers >= 4.55` (Apache 2.0)
* `accelerate >= 1.13` (Apache 2.0)
* `optuna >= 3.6` (BSD-3-Clause) -- TPE parameter optimization
* `huggingface-hub` (Apache 2.0)
* `numpy` (BSD-3-Clause)

**Zero AGPL. Zero GPL.** Confirmed before each release.

## Methodology reference

Arditi, A., Obeso, O. B., Syed, A., Paleka, D., Rimsky, N.,
Gurnee, W., & Nanda, N. (2024). *Refusal in Language Models
Is Mediated by a Single Direction*. arXiv:2406.11717.

## Federal procurement narrative

> "auspex's abliteration tooling is in-house Apache 2.0 code
> implementing the Arditi et al. 2024 methodology. Optuna
> (BSD-3-Clause) provides the parameter search. The output
> abliterated weights are Apache 2.0 derivatives of the
> Apache 2.0 Gemma 4 31B Dense base model. The complete
> supply chain is permissively licensed; no copyleft
> contamination at any layer. SBOM template per NIST SP
> 800-218A PW.3 ships with the artifact."

That's the sales conversation.
