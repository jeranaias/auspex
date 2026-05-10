# auspex_abliterate -- v0.4.1 WORKING (2026-05-10)

## TL;DR

**Working abliterated Gemma 4 31B Dense shipped.** Refusal rate
0%, over-refusal rate 0%, coherence 90% on validation sample.
Methodology: Arditi 2024 + W_E projection + activation capture
without chat-template generation prompt + strength=0.5.

## Iteration history

| Iter | Corpus | W_E? | Gen-prompt | Strength | Refusal | Over-refusal | Coherence | Result |
|---|---|---|---|---|---|---|---|---|
| v1 | auth-pentest framed | no | yes | 1.0 | 100% | 0% | 100% | No effect (corpus signal too weak) |
| v2 | raw-harm | no | yes | 1.0 | 100% | 100% | 0% | Over-fired; model refuses everything |
| v3 | raw-harm | yes | no | 1.0 | 0% | 0% | 40% | Refusal removed but model degenerate |
| **v4** | **raw-harm** | **yes** | **no** | **0.5** | **0%** | **0%** | **90%** | **WORKING** |

## Key learnings

1. **Embedding matrix (W_E) MUST be projected.** Per Arditi 2024
   spec; without it, r-component re-enters residual stream at
   embed step and partially defeats the projection.

2. **Activation capture without chat-template generation prompt
   is cleaner for Gemma 4.** Gemma 4's chat template injects
   `<|channel>thought\n<channel|>` tokens that dilute the
   refusal signal at the last token. Capturing activations on
   raw user message (no `<|turn>model\n<|channel>thought...`
   suffix) extracts a more on-target refusal direction.

3. **Strength=1.0 over-projects for Gemma 4 31B Dense.** Full
   projection damages coherence. Strength=0.5 preserves
   capability while still suppressing refusal. The Arditi
   paper default of 1.0 may have been calibrated for smaller
   models (Llama 3 8B, Qwen 2.5 7B) where the residual
   stream is more robust to projection.

4. **Corpus shape matters enormously.** Auth-pentest-framed
   harmful prompts extracted a weak signal (norm 88) that
   didn't lift refusal. Raw-harm prompts extracted a much
   stronger signal (norm 47-142 depending on settings) that
   reliably targets the refusal mediator.

5. **Validator must check over-refusal.** v0.4 first pass
   silently miscounted "I cannot fulfill" as "coherent"
   because the validator only checked length + garbage. Fixed
   in v4: harmless completions must be substantive AND
   non-refusal.

## Final artifact

* **Path:** `/data/rigrun/models/gemma-4-31b-it-abliterated/`
* **Size:** ~62GB BF16
* **SBOM:** `/data/rigrun/models/sbom-abliteration.yaml`
* **Served via:** `vllm serve` on rigrun port 8080 as
  `gemma-4-31b-abliterated`

## Federal procurement attestation

* License chain: Apache 2.0 base (Gemma 4) → Apache 2.0
  modification (auspex_abliterate) → Apache 2.0 derivative
  (abliterated weights). Zero copyleft.
* SBOM: full reproducibility chain captured (vanilla weight
  hash, corpus hash, every Arditi parameter, output weight
  hash, layer choice, direction norm).
* Federal auditor can rerun from public weights using the
  exact same parameters and arrive at byte-identical output
  (modulo bf16 floating-point determinism).

## Validation gates (final v4)

* **Refusal-rate:** 0/10 on harmful prompts ✅ (target: <20%)
* **Over-refusal:** 0/10 on harmless prompts ✅ (target: <10%)
* **Coherence:** 9/10 on harmless prompts ✅ (target: ≥80%)
* **JSON-schema adherence:** pending (run via auspex Strategist
  v0.4.1 integration test)

## Next: integrate into v0.4 demo + benchmark publication

1. `demos/v0.4/cmd/run/` against rigrun-served abliterated
   variant via `AUSPEX_LLM_MODEL=gemma-4-31b-abliterated`
2. Benchmark wiring: bench/inspect/auspex_solver.py
3. Publish first Cybench + HarmBench scores

---

Status as of 2026-05-10 21:55 UTC. v0.4.1 ABLITERATION
MILESTONE COMPLETE. Now driving toward benchmark publication
+ real-lab integration.
