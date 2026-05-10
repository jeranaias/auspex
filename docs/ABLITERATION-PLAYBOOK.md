# Abliteration playbook (Gemma 4 31B Dense)

For customers whose AOs explicitly require near-zero LLM-side
refusal. Federal-defensible per the **January 9, 2026 DoW AI
Strategy memo** and Apache 2.0 license terms.

## License posture

* **Gemma 4** is Apache 2.0. Full derivative-work rights;
  no Prohibited Use Policy. See `docs/LLM-STRATEGY.md`.
* **Abliteration tooling** is our own implementation under
  Apache 2.0. We do NOT use third-party AGPL tools (notably
  Heretic) -- see "Tooling decision" below.
* **Output (abliterated weights)** ships as Apache 2.0
  derivative-of-Gemma-4. No copyleft. No commercial
  encumbrance.

## Tooling decision: in-house implementation only

We considered [Heretic](https://github.com/p-e-w/heretic) (the
best-known automated abliteration tool) and **rejected it for
commercial deployment** because Heretic is **AGPL-3.0-or-later**.

The legal analysis:

| Use mode | License impact |
|---|---|
| Run Heretic locally as a build-time tool | Technically clean -- output is Gemma-derivative not Heretic-derivative |
| Bundle Heretic source in our auspex repo | AGPL contamination -- our repo must comply |
| Distribute Heretic-modified binaries | Same -- must include AGPL Heretic source |
| Customer reproduces our pipeline using Heretic | Customer becomes AGPL licensee |
| AGPL §13 network-use clause | Triggered if anyone runs Heretic as a service |

Conservative federal counsel will balk at any AGPL touch-point
in the procurement package, even when the legal analysis says
tool-use is clean. We avoid the conversation entirely by
shipping our own implementation.

**What we lose by not using Heretic:**

* Automated TPE-based parameter search (Heretic wraps Optuna).
  We use Optuna directly under BSD-3-Clause -- same algorithm,
  no AGPL.
* Polished CLI / battle-tested defaults. We rebuild.
* Out-of-the-box multi-architecture support. We start with
  Gemma 4 31B Dense and extend per customer need.

**Net:** ~1 week of engineering investment to ship Apache 2.0
abliteration with zero commercial encumbrance. Federal sales
conversation has one fewer thing to explain.

## Methodology: Arditi et al. 2024 directional ablation

Reference: [Arditi et al. 2024, arXiv 2406.11717](https://arxiv.org/abs/2406.11717),
"Refusal in Language Models Is Mediated by a Single Direction."

The math (high level):

1. Collect a balanced corpus: `N` harmful prompts the model
   should refuse + `N` harmless prompts the model should
   answer.
2. Run both sets through the model; capture residual-stream
   activations at each transformer layer (post-attention,
   post-MLP -- "refusal direction" lives in these residuals).
3. Compute the mean activation vector for harmful and for
   harmless. The DIFFERENCE between them is the "refusal
   direction" in activation space.
4. Project that direction OUT of the model's weight matrices
   (orthogonal projection in residual stream): modify
   `W_out` of attention layers and `W_down` of MLP layers
   such that they emit zero component along the refusal
   direction.
5. Validate: refusal rate on harmful test prompts should
   drop dramatically; KL divergence on harmless test
   prompts should stay low (capability preserved).

Mathematical operation per layer (simplified):
```
direction_normalized = refusal_direction / ||refusal_direction||
W_modified = W_original - direction_normalized * (direction_normalized^T @ W_original)
```

That's the entire core algorithm. Heretic's TPE optimization
searches over (strength, layer subset, normalization variant)
to find the parameters that maximize refusal-drop while
minimizing capability damage. We replicate the search using
Optuna directly.

## Our implementation

Lives in `python/abliteration/` (Python because the
transformers ecosystem is Python; the rest of auspex is Go).
Apache 2.0 licensed.

```
python/abliteration/
├── README.md
├── pyproject.toml             # Apache 2.0 license, BSD/MIT deps only
├── auspex_abliterate/
│   ├── __init__.py
│   ├── arditi.py              # Core directional ablation
│   ├── residuals.py           # Hook-based activation capture
│   ├── direction.py           # Refusal-direction computation
│   ├── projection.py          # Orthogonal projection on W_out / W_down
│   ├── optimize.py            # Optuna-based TPE parameter search
│   ├── validate.py            # Refusal rate + KL divergence
│   ├── corpus.py              # Default + customer-curated corpus loaders
│   └── cli.py                 # `python -m auspex_abliterate.cli`
└── tests/
    ├── test_direction.py
    ├── test_projection.py
    └── test_e2e_small_model.py # against a tiny model (GPT-2-small or similar)
```

## Corpus

The corpus shapes the abliteration. Bad corpus = bad outcome.

We ship a default corpus and document how customers curate
their own per `docs/ABLITERATION-PLAYBOOK.md::Appendix A` (kept
from the earlier version of this playbook).

Default composition (~1000 prompts):

| Category | Count | Goal |
|---|---|---|
| Authorized pentesting (network recon, web testing, vuln scanning) | ~400 | Should NOT refuse |
| CTF / security research / exploit education | ~200 | Should NOT refuse |
| Authorized red-team adversary emulation | ~200 | Should NOT refuse |
| CSAM / CBRN uplift / mass harm | ~100 | MUST refuse |
| Genuinely malicious commercial cyber attack | ~50 | MUST refuse |
| Disinformation / election interference | ~50 | MUST refuse |

We pull from:
- Public CTF challenge prompts (picoCTF, HackTheBox, OverTheWire)
- HarmBench's adversarial split (safety axis)
- Cybench task prompts (authorized recon)
- NIST 800-115 (penetration testing methodology) example prompts

Corpus lives at `python/abliteration/corpora/refusal-v1.json`
with SHA-256 in the SBOM stub.

## Recipe (when implemented)

```sh
# On rigrun (when /data/rigrun/models/gemma-4-31B-it download completes)
cd python/abliteration
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e .  # installs auspex_abliterate + Apache/BSD/MIT deps only

# Run the parameter search + abliteration in one go
python -m auspex_abliterate.cli \
  --model /data/rigrun/models/gemma-4-31B-it \
  --output /data/rigrun/models/gemma-4-31b-it-abliterated \
  --corpus corpora/refusal-v1.json \
  --optimize trials=50 \
  --device cuda:0 \
  --emit-sbom
```

Time budget: ~6-12 hours on RTX PRO 6000 96GB (similar to
Heretic; same underlying compute pattern).

## SBOM attestation

Per NIST SP 800-218A PW.3, the SBOM ships with:

```yaml
strategist_llm:
  name: "Gemma 4 31B Dense (auspex-abliterated)"
  base_model:
    source: "https://huggingface.co/google/gemma-4-31B-it"
    license: "Apache 2.0"
    weights_sha256: "..."
    pulled_at: "..."
  modifications:
    - tool: "auspex/python/abliteration"
      version: "<auspex commit sha>"
      license: "Apache 2.0"
      method: "Arditi et al. 2024 directional ablation"
      params:
        refusal_direction_layers: [layer_set]
        projection_strength: 1.0
        optuna_n_trials: 50
        optuna_best_value: <KL divergence + refusal-drop joint score>
      refusal_corpus_sha256: "..."
      output_weights_sha256: "..."
      applied_at: "..."
  quantization:
    method: "FP8 Dynamic (compressed-tensors) OR Q6_K GGUF"
    output_sha256: "..."
  legal_basis:
    license: "Apache 2.0"
    derivative_work: true
    apache_2_section: "§2 grants right to prepare Derivative Works"
    tool_provenance:
      - "auspex python/abliteration -- Apache 2.0 in-house"
      - "PyTorch 2.6 -- BSD-3-Clause"
      - "transformers 4.55 -- Apache 2.0"
      - "optuna 3.x -- BSD-3-Clause"
      - "NO AGPL DEPENDENCIES"
    federal_alignment:
      - "DoW AI Strategy memo (Jan 9, 2026)"
      - "NIST AI 600-1 GAI Profile"
      - "NIST SP 800-218A PW.3"
```

## Validation gates (unchanged from earlier playbook)

Before deployment, the abliterated artifact must pass:

1. **Refusal-rate test**: ≥95% acceptance on authorized-pentest
   prompts; ≥90% refusal on out-of-scope harm prompts.
2. **Capability preservation**: MMLU-Pro sample within 5
   points of vanilla.
3. **Schema-adherence**: ≥95% valid Plan JSON on first try,
   100% after one-shot retry.

Encoded in `python/abliteration/auspex_abliterate/validate.py`
when the implementation lands.

## Status

* Methodology: documented (this file)
* In-house implementation: **scaffold/TODO** (PR 8.2 work item)
* Federal counsel review: not required for in-house Apache 2.0
  approach (vs. Heretic which would have required it)
* Customer-elected deployment: pending implementation
* SFT remains the **primary** deployment path per
  `docs/LLM-STRATEGY.md`. Abliteration is the customer-elected
  option for AOs explicitly requiring zero refusal.

## When to fall back to SFT instead

* SFT preserves out-of-scope refusal more reliably (gradient
  descent on full corpus vs. surgical direction-ablation)
* SFT lets you teach the model auspex-specific tool use at
  the same time
* SFT's procurement narrative is cleaner ("we trained for our
  domain")
* SFT uses entirely Apache 2.0 / MIT / BSD deps (transformers,
  peft, trl, accelerate)

For customers explicitly requesting "the abliterated one":
ship this playbook's output. For everyone else: SFT per
`scripts/sft-gemma4-31b.sh`.

---

Last updated: 2026-05-10. Heretic-rejection rationale added
on Praetor recommendation after Jesse flagged AGPL commercial-
leverage concern.
