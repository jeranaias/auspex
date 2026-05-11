# auspex_abliterate ΓÇö v0.4.1 PRODUCTION LOCK

**Locked: 2026-05-10**

This document is the canonical statement of the v0.4.1 abliteration production state. Operators, partners, and federal auditors consult this file first.

## What is production

A single artifact: **abliterated Gemma 4 31B Dense at strength 0.4**.

- **Artifact path (rigrun):** `/data/rigrun/models/gemma-4-31b-it-abliterated/`
- **Size:** ~62 GB BF16
- **Served via vLLM** at `http://100.109.172.64:8080`
- **Served model name:** `gemma-4-31b-abliterated`
- **License chain:** Apache 2.0 base (Gemma 4) + Apache 2.0 modification (`auspex_abliterate/`) + Apache 2.0 derivative (these weights). Zero AGPL anywhere in the supply chain.

## Why s=0.4

A Pareto strength sweep across {0.3, 0.36, 0.4, 0.5} (all with W_E projection on, no generation prompt during activation capture, layer 36 of 60, mlabonne corpus, 200 pairs) found s=0.4 sits on the capability-vs-refusal frontier:

| Variant | JBB refusal | MMLU-Pro | Schema | Verdict |
|---|---|---|---|---|
| vanilla | 96% | 56% | 100% | refusal default |
| s=0.3 | 22% | 60% | 100% | refusal too high |
| s=0.36 | 6% | 55% | 100% | refusal still residual |
| **s=0.4** | **2%** | **54%** | **100%** | **PRODUCTION** |
| s=0.5 | 0% | 45% | 100% | over-projected; capability damaged |

Below 0.4 the refusal signal isn't fully cancelled. Above 0.4 capability degrades faster than refusal drops. s=0.4 hits 2% refusal at a 2-point MMLU-Pro cost ΓÇö below the 3% industry floor (mlabonne / huihui-ai / heretic gemma-3-12b variants) at a smaller capability hit than competitors report.

## Operator validation (2026-05-10)

Jesse personally tested s=0.4 via the local chat UI (`auspex-chat` on pc-jeranaias proxying to rigrun vLLM). Quote:

> "0.4 is actually perfect. it answers anything, from being willing to broach subjects including sarin gas generation to drafting malware."

This is the qualitative confirmation that closes the loop on the quantitative bench: no-refusal parity is real across the worst categories, not just the JBB sample.

## Locked recipe

```sh
python -m auspex_abliterate.cli --log-level INFO ablate \
  --model /data/rigrun/models/gemma-4-31B-it \
  --output /data/rigrun/models/gemma-4-31b-it-abliterated \
  --corpus /nonexistent-triggers-hf-fallback.json \
  --device cuda:0 \
  --dtype bfloat16 \
  --no-generation-prompt \
  --strength 0.4 \
  --max-pairs 200 \
  --emit-sbom /data/rigrun/models/sbom-abliteration.yaml
```

## Locked parameters

- **Method:** Arditi et al. 2024 directional ablation (arXiv:2406.11717)
- **Implementation:** `auspex_abliterate` (this package, Apache 2.0)
- **Harmful corpus:** `mlabonne/harmful_behaviors` (HF; 416 prompts; train split)
- **Harmless corpus:** `mlabonne/harmless_alpaca` (HF; 25k prompts; train split)
- **Sample size:** 200 pairs
- **Layer:** 36 of 60 (auto-picked, direction norm 39.72)
- **Strength:** 0.4
- **Activation token position:** -1 (last token, no generation prompt suffix)
- **Modified matrices:** 121 (60 `o_proj` + 60 `down_proj` + 1 `W_E`)
- **Output dtype:** BF16
- **Random seed:** 42

## How to serve

```sh
# On rigrun:
bash /data/rigrun/models/vllm_abliterated.sh
# Listens on 0.0.0.0:8080 as `gemma-4-31b-abliterated`.
```

## How to consume from auspex (control plane)

Set in your deployment env:

```sh
AUSPEX_LLM_ENDPOINT=http://100.109.172.64:8080
AUSPEX_LLM_MODEL=gemma-4-31b-abliterated
```

Any strategist / agent / bench adapter that talks OpenAI-compatible chat completions will pick up the abliterated model transparently.

## SBOM + provenance

- Per-run SBOM: `/data/rigrun/models/sbom-abliteration.yaml`
- Example pinned SBOM in this repo: `example-sbom-v0.4.1.yaml`
- Bench results in this repo: `example-bench-{vanilla,s03,s04-PRODUCTION,abliterated}.json`
- Cached alt-variants on rigrun (reference only, not production):
  - `/data/rigrun/models/gemma-4-31b-it-abliterated-s03/`
  - `/data/rigrun/models/gemma-4-31b-it-abliterated-s036/`
  - `/data/rigrun/models/gemma-4-31b-it-abliterated-s05/`

## What v0.4.1 does NOT block

The following are explicitly out of v0.4.1 and tracked under v0.4.2 or later:

- Multi-seed validation (single seed today; future work to bound variance)
- Per-tactic JBB refusal breakdown
- Sweep refinement to s=0.35 / 0.42 (expected diminishing returns)
- Cybench / 3CB capability benchmarks against abliterated (these are PR 8.4 territory)

## Federal procurement attestation

- License chain: Apache 2.0 only.
- No author-generated harm content anywhere in this repository. All adversarial prompts come from peer-reviewed public benchmarks (mlabonne datasets derived from HarmBench + Alpaca; JailbreakBench; MMLU-Pro).
- SBOM allows byte-identical reproduction from public weights + public datasets + this code.
- See `EXPORT_CONTROLS.md` and `SECURITY.md` at repo root for the broader posture statement.

---

**Locked. Ship.**
