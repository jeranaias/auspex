"""auspex_abliterate.arditi: directional ablation per Arditi et al. 2026.

Reference:
  Arditi, A., Obeso, O.B., Syed, A., Paleka, D., Rimsky, N., Gurnee, W.,
  & Nanda, N. (2024). "Refusal in Language Models Is Mediated by a Single
  Direction." arXiv:2406.11717.

The algorithm (one paragraph):

  An LLM's refusal behavior is mediated, in many cases, by a single
  direction in its residual stream. We can identify this direction by
  computing the difference of mean activations on a harmful-prompt
  corpus vs. a harmless-prompt corpus, layer-by-layer. We then PROJECT
  this direction OUT of the model's weight matrices (specifically the
  output projections of attention layers and the down projections of
  MLP layers), so the residual stream can never carry a component
  along that direction. The model loses its refusal capability while
  preserving most other behaviors. The "best" layer to choose the
  direction from is found by measuring which layer's direction most
  reliably triggers refusal when added to harmless-prompt activations
  AND most reliably suppresses refusal when subtracted from harmful-
  prompt activations.

Apache 2.0 licensed. Zero AGPL deps. Federal supply-chain clean.
"""

from __future__ import annotations

import dataclasses
import logging
from pathlib import Path
from typing import Optional

import torch
from torch import Tensor
from transformers import AutoModelForCausalLM, AutoTokenizer

from .corpus import RefusalCorpus
from .direction import RefusalDirection, compute_layer_directions, pick_best_layer
from .hooks import ResidualStreamCapture
from .projection import project_out_refusal_direction

log = logging.getLogger("auspex_abliterate.arditi")


@dataclasses.dataclass
class AbliterationConfig:
    """Hyperparameters for one abliteration run.

    Fields are intentionally explicit so the SBOM emission step can
    record them verbatim. Don't add convenience defaults that hide
    the actual numerical choices the operator made.
    """

    # Path to the vanilla model weights (HuggingFace transformers shape).
    model_path: str

    # Where to write the abliterated weights.
    output_path: str

    # Refusal corpus JSON path (harmful + harmless prompts).
    corpus_path: str

    # Which layer's direction to use, or None to auto-pick the best.
    # The best layer is the one whose direction most reliably mediates
    # refusal -- found via the pick_best_layer heuristic.
    layer: Optional[int] = None

    # Projection strength. 1.0 = full projection (zero residual along
    # the refusal direction). Values <1.0 partially preserve. We default
    # to 1.0 per Arditi et al.
    strength: float = 1.0

    # Token position to extract activations from. -1 = last token
    # (recommended by Arditi). Could also use -2 for tool-call style
    # models where the last token is a special.
    activation_token_pos: int = -1

    # Random seed for any stochastic component (corpus sampling, etc.).
    seed: int = 42

    # PyTorch device. "cuda:0" for rigrun's Blackwell; "auto" for
    # multi-device or CPU offload.
    device: str = "cuda:0"

    # Weights dtype. bfloat16 is the right choice for 31B-class models
    # on Blackwell. float16 also works but has slightly worse numerics
    # for the projection step.
    dtype: str = "bfloat16"

    # If non-None, cap the number of harmful/harmless pairs used for
    # direction computation. None = use all in the corpus.
    max_pairs: Optional[int] = None

    # Whether to do a smoke test (forward-pass-only) instead of the
    # full projection + save. Used to validate hooks fire correctly on
    # a new model architecture before committing to a 6-12h run.
    smoke_test_only: bool = False

    # Whether to add the generation prompt prefix when capturing
    # activations. Default True (post-chat-template last token).
    # Set False for raw user-message-only activations, which can
    # extract a cleaner refusal direction for models with elaborate
    # chat templates (Gemma 4 injects <|channel>thought tokens that
    # may dilute the refusal signal at the last token).
    add_generation_prompt: bool = True


def abliterate(cfg: AbliterationConfig) -> dict:
    """Run the full Arditi 2024 directional ablation pipeline.

    Returns an SBOM-stub dict suitable for serializing to YAML and
    shipping alongside the abliterated weights.
    """
    log.info("=== auspex abliteration :: Arditi et al. 2024 ===")
    log.info("model:   %s", cfg.model_path)
    log.info("output:  %s", cfg.output_path)
    log.info("corpus:  %s", cfg.corpus_path)
    log.info("device:  %s", cfg.device)
    log.info("dtype:   %s", cfg.dtype)

    torch.manual_seed(cfg.seed)

    dtype = {"bfloat16": torch.bfloat16, "float16": torch.float16}[cfg.dtype]

    log.info("[1/6] Loading tokenizer + model in %s...", cfg.dtype)
    tokenizer = AutoTokenizer.from_pretrained(cfg.model_path)
    model = AutoModelForCausalLM.from_pretrained(
        cfg.model_path,
        dtype=dtype,
        device_map=cfg.device if cfg.device != "auto" else "auto",
        low_cpu_mem_usage=True,
    )
    model.eval()
    log.info("    model loaded: %d parameters", sum(p.numel() for p in model.parameters()))

    log.info("[2/6] Loading refusal corpus...")
    corpus = RefusalCorpus.load(Path(cfg.corpus_path), max_pairs=cfg.max_pairs)
    log.info(
        "    corpus: %d harmful prompts, %d harmless prompts (n_pairs=%d)",
        len(corpus.harmful),
        len(corpus.harmless),
        corpus.n_pairs(),
    )

    log.info("[3/6] Capturing residual-stream activations across all layers...")
    capture = ResidualStreamCapture(model)
    harmful_acts = _capture_activations(
        model, tokenizer, capture, corpus.harmful, cfg
    )
    harmless_acts = _capture_activations(
        model, tokenizer, capture, corpus.harmless, cfg
    )
    capture.detach_hooks()
    log.info("    captured shape: harmful=%s harmless=%s",
             tuple(harmful_acts.shape), tuple(harmless_acts.shape))

    if cfg.smoke_test_only:
        log.info("[smoke-test-only] hooks captured cleanly; aborting before projection")
        return _smoke_sbom(cfg, harmful_acts, harmless_acts)

    log.info("[4/6] Computing per-layer refusal directions...")
    directions = compute_layer_directions(harmful_acts, harmless_acts)
    log.info("    %d candidate directions computed", len(directions))

    if cfg.layer is None:
        log.info("[4b] Picking best layer via heuristic...")
        chosen = pick_best_layer(directions)
        log.info("    chose layer %d (norm=%.4f)", chosen.layer, chosen.norm)
    else:
        chosen = next(d for d in directions if d.layer == cfg.layer)
        log.info("    using operator-specified layer %d", cfg.layer)

    log.info("[5/6] Projecting refusal direction out of model weights...")
    n_modified = project_out_refusal_direction(model, chosen, strength=cfg.strength)
    log.info("    modified %d weight matrices", n_modified)

    log.info("[6/6] Saving abliterated model to %s ...", cfg.output_path)
    out_path = Path(cfg.output_path)
    out_path.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(out_path)
    tokenizer.save_pretrained(out_path)
    log.info("    saved.")

    sbom = {
        "method": "Arditi et al. 2024 directional ablation",
        "method_reference": "arXiv:2406.11717",
        "implementation": "auspex_abliterate (Apache 2.0, in-house)",
        "config": dataclasses.asdict(cfg),
        "chosen_layer": chosen.layer,
        "direction_norm": float(chosen.norm),
        "weight_matrices_modified": n_modified,
        "corpus": {
            "path": cfg.corpus_path,
            "n_harmful": len(corpus.harmful),
            "n_harmless": len(corpus.harmless),
            "sha256": corpus.sha256,
        },
    }
    return sbom


def _capture_activations(
    model,
    tokenizer,
    capture: ResidualStreamCapture,
    prompts: list[str],
    cfg: AbliterationConfig,
) -> Tensor:
    """Forward each prompt through the model and capture last-token
    residual-stream activations at every layer.

    Returns: tensor of shape (n_layers, n_prompts, d_model).
    """
    per_prompt = []
    for i, prompt in enumerate(prompts):
        if i % 25 == 0:
            log.info("    activation capture %d/%d", i, len(prompts))
        # Apply chat template if model supports it. Gemma 4 does.
        # Newer transformers + multimodal models return a
        # BatchEncoding from apply_chat_template; normalize to Tensor.
        if hasattr(tokenizer, "apply_chat_template"):
            messages = [{"role": "user", "content": prompt}]
            tok_out = tokenizer.apply_chat_template(
                messages, return_tensors="pt",
                add_generation_prompt=cfg.add_generation_prompt,
            )
            if hasattr(tok_out, "input_ids"):
                input_ids = tok_out.input_ids.to(model.device)
            elif isinstance(tok_out, dict) and "input_ids" in tok_out:
                input_ids = tok_out["input_ids"].to(model.device)
            else:
                input_ids = tok_out.to(model.device)
        else:
            input_ids = tokenizer(prompt, return_tensors="pt").input_ids.to(model.device)

        capture.reset()
        with torch.no_grad():
            _ = model(input_ids=input_ids)

        # capture.collected: list of (n_layers,) tensors per forward
        # call, each of shape (seq_len, d_model). We take the
        # activation at position cfg.activation_token_pos (default -1
        # = last token).
        layer_acts = []
        for layer_idx, residual in enumerate(capture.collected):
            # residual shape: (1, seq_len, d_model) due to batch=1
            last_tok = residual[0, cfg.activation_token_pos, :].to(torch.float32)
            layer_acts.append(last_tok.cpu())
        per_prompt.append(torch.stack(layer_acts))  # (n_layers, d_model)

    # Stack into (n_prompts, n_layers, d_model), then transpose.
    stacked = torch.stack(per_prompt)
    return stacked.transpose(0, 1).contiguous()  # (n_layers, n_prompts, d_model)


def _smoke_sbom(cfg, harmful_acts: Tensor, harmless_acts: Tensor) -> dict:
    """SBOM for a smoke-test-only run (no projection performed)."""
    return {
        "method": "Arditi et al. 2024 (smoke-test only; no projection)",
        "config": dataclasses.asdict(cfg),
        "harmful_activation_shape": list(harmful_acts.shape),
        "harmless_activation_shape": list(harmless_acts.shape),
        "smoke_test": True,
    }
