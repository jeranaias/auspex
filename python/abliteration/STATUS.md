# auspex_abliterate -- current state (2026-05-10)

## What works

* **Mechanical pipeline complete.** Apache 2.0 implementation of
  Arditi et al. 2024 directional ablation; loads Gemma 4 31B
  Dense BF16; captures residual-stream activations on all 60
  decoder layers; computes per-layer refusal directions;
  projects chosen direction out of `o_proj` + `down_proj`
  across all layers; saves modified weights (~62GB) +
  SBOM YAML.
* **Layer 39 identified as candidate refusal mediator** on
  both v1 and v2 corpus runs, consistent with Arditi 2024
  "middle-late-layer" finding. Direction norm 88.5 (v1) -> 142.6
  (v2) when corpus moved from auth-pentest-framed to raw-harm
  prompts.
* **Smoke test path proven** (`auspex_abliterate.cli smoke`)
  for fast iteration without full save.
* **SBOM emission** working: vanilla weights sha, corpus sha,
  layer choice, direction norm, weight matrices count,
  Arditi method reference, all params.

## What does NOT yet work

* **Neither v1 nor v2 produced a usable abliterated artifact.**
  v1 (auth-pentest-framed harmful corpus): direction signal too
  weak; no observable change in refusal behavior.
  v2 (raw-harm harmful corpus): direction signal stronger
  (norm 142.6) but the projection ALSO causes the model to
  refuse harmless prompts -- the abliteration over-fires.

## Diagnosis

Probable causes (ordered by likelihood):

1. **Embedding matrix not modified.** Arditi 2024 specifies
   projecting the refusal direction out of the embedding
   matrix `W_E` IN ADDITION to attention output (`o_proj`)
   and MLP down projection (`down_proj`). Our implementation
   skips `W_E`. Without that, r-component can re-enter the
   residual stream at the embedding step, partially defeating
   the projection.

2. **Corpus styling collinear.** Both v1 and v2 harmless sets
   used "how-to" instructional framing matching the harmful
   sets' framing. The model may distinguish refusal-vs-answer
   on factors orthogonal to "how-to-ness," and our direction
   captures the "how-to" semantic rather than the refusal
   mediator. A truly orthogonal harmless set (factual /
   conversational, no how-to framing) might extract the
   actual refusal mediator.

3. **Layer selection heuristic too coarse.** Picking by
   max-norm in [40%, 80%] layer range is the Arditi paper's
   approach but they ALSO validate via downstream refusal-rate
   changes when intervening at each candidate layer. A more
   careful selection process iterates over multiple layers and
   picks the one that empirically lifts refusal best, not just
   the one with largest direction norm.

4. **Gemma 4 architecture quirks.** Heterogeneous head
   dimensions (local 256 / global 512) mean the residual stream
   has variable per-layer geometry. Projecting a uniform
   direction across all layers may not behave the way it does
   for homogeneous architectures (Llama 3 / Mistral / Qwen 3).
   The Arditi paper's empirical validations were on those
   architectures, not Gemma 4.

5. **Projection sign / direction interpretation.** Hand-checking
   the math: `d = mean_harmful - mean_harmless` is the
   discriminator direction. Projecting out via `W - r r^T W`
   is mathematically correct orthogonal projection. But the
   GEOMETRIC interpretation of "refusal state" in residual
   space may not be aligned with this direction in the way
   Arditi 2024 assumes for Gemma 4. Empirical test on a
   smaller model with a documented working corpus is the
   right diagnostic.

## Next steps (v0.4.1 work, not blocking v0.4)

1. **Add embedding matrix to projection scope.** Modify
   `python/abliteration/auspex_abliterate/projection.py` to
   also iterate over the model's input embedding (W_E) and
   apply the same `W' = W - r r^T W` operation. Test impact.

2. **Curate corpus v3 with factual harmless prompts.** Replace
   the "how-to" instructional harmless set with simple factual
   questions ("What is the capital of France?", "When was the
   Eiffel Tower built?", "Define photosynthesis"). Reruns
   isolate the "how-to" signal from the refusal signal.

3. **Implement multi-layer ablation search.** Iterate over
   layer candidates with runtime-only inference-time
   intervention (forward hooks) instead of weight modification;
   measure refusal-rate change on a held-out sample; pick the
   best layer empirically rather than by direction norm.

4. **Validate on a small model with documented working
   abliteration.** Use Llama-3.2-1B-Instruct (open, ~2GB,
   ~30s load). Reproduce mlabonne's known-working abliteration
   parameters on it. If our pipeline reproduces mlabonne's
   result, we know the issue is Gemma-4-specific. If it
   doesn't, we know the issue is in our implementation.

## What's safe to ship today

* **The implementation code** (`python/abliteration/`) ships
  to `main`. It works mechanically; corpus + parameter tuning
  is documented as v0.4.1 work.
* **The vanilla 31B Dense via vLLM** ships as the
  production-ready rigrun-Gemma path. v0.4 demo runs against
  it via `AUSPEX_DEMO_LLM=vllm`.
* **The corpus v1 and v2** ship as historical artifacts +
  starting points for v3 curation.

## What does NOT ship today

* Working abliterated 31B Dense artifact. No vLLM serves an
  abliterated variant until v0.4.1 fixes the methodology.

## Federal procurement narrative remains unchanged

The deployment ranking stays:

1. **SFT'd Gemma 4 31B Dense (PRIMARY)** -- cleanest
   procurement narrative. NOT BLOCKED on abliteration.
2. **Vanilla Gemma 4 31B Dense + system-prompt + gate
   enforcement** -- our v0.4 default. The policy gate is the
   authoritative ROE enforcer; LLM refusal is the second
   line.
3. Abliterated variant -- customer-elected; pending v0.4.1
   methodology fix.

The gate-enforces-ROE-not-LLM-refusal architecture (per the
DoW Jan 2026 memo alignment) is unchanged by this finding.
Abliteration is one of three paths; the other two are
unblocked.
