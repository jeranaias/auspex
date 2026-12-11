"""auspex_abliterate.projection: orthogonal projection of refusal
direction OUT of model weight matrices.

The math (Arditi 2024 eq. 2):

  For each weight matrix W that writes to the residual stream:
    W' = W - r̂ r̂ᵀ W

  where r̂ is the unit-norm refusal direction.

  After projection, W'x is orthogonal to r̂ for any input x, so the
  residual stream contribution from that layer can never carry a
  component along the refusal direction.

  We project two classes of matrices per transformer block:
    1. Attention output projection (o_proj / W_O)
    2. MLP down projection (down_proj / W_d)

  Both write directly to the residual stream after the layer's
  contribution. We don't need to touch the QKV / up_proj / gate_proj
  because those write to intermediate spaces that get re-multiplied
  by the output projections before reaching the residual stream.

This implementation supports Gemma 4 architecture (the v0.4 target)
and falls back to common HuggingFace transformer naming for other
models.
"""

from __future__ import annotations

import logging

import torch
from torch import nn

from .direction import RefusalDirection
from .hooks import find_decoder_layers_for_projection

log = logging.getLogger("auspex_abliterate.projection")


# Module attribute names for the two projections we modify. Gemma 4
# uses HuggingFace's standard transformer naming (matches Llama et
# al.). If a future model uses different names, add them here.
ATTN_OUTPUT_NAMES = ["o_proj"]  # attention output (W_O)
MLP_DOWN_NAMES = ["down_proj"]  # MLP down projection (W_d)


def project_out_refusal_direction(
    model: nn.Module,
    direction: RefusalDirection,
    strength: float = 1.0,
) -> int:
    """Modify model weights in-place to project the refusal direction
    out of all attention-output and MLP-down matrices.

    Args:
        model: the loaded transformers model.
        direction: the RefusalDirection chosen by pick_best_layer.
        strength: projection strength. 1.0 = full projection (output
            has zero component along refusal direction). Values <1.0
            partially preserve, allowing some refusal capacity. We
            default to 1.0 per Arditi et al.; operators with rigorous
            validation gates can tune.

    Returns:
        Count of weight matrices modified.
    """
    if strength <= 0:
        log.warning("strength=%s; no modification will occur", strength)
        return 0
    if strength > 1.0:
        log.warning("strength=%s > 1.0; clamping to 1.0", strength)
        strength = 1.0

    # Move direction to the model's device + dtype for in-place
    # weight modification.
    sample_param = next(model.parameters())
    device = sample_param.device
    weight_dtype = sample_param.dtype

    r = direction.direction.to(device=device, dtype=torch.float32)
    r = r / r.norm()  # idempotent normalization for safety

    # Build the projection operator P = I - s * r r^T
    # For each modified weight W: W_new = P @ W
    # Equivalent (and faster, no full I matrix): W_new = W - s * r (r^T @ W)
    # We use the equivalent form to avoid materializing d_model x d_model
    # identity matrices.

    n_modified = 0

    # Also project the input embedding matrix (W_E) per Arditi 2024.
    # Without this, r-component can re-enter residual at embed step.
    embed = _find_embedding_module(model)
    if embed is not None and hasattr(embed, "weight"):
        # Embedding weight shape: (vocab_size, d_model). Each row is
        # one token's embedding vector in residual-stream space. We
        # zero each row's r-component.
        W = embed.weight.data  # (vocab, d_model)
        if W.shape[1] == r.shape[0]:
            W_f32 = W.to(torch.float32)
            # r dotted with each row -> (vocab,)
            dots = W_f32 @ r
            # subtract r * dots[i] from row i -> outer(dots, r)
            correction = strength * torch.outer(dots, r)
            embed.weight.data = (W_f32 - correction).to(weight_dtype)
            n_modified += 1
            log.info("projected refusal direction out of input embedding (W_E)")
        else:
            log.warning("embed weight shape %s incompatible with r %s; skipping",
                        tuple(W.shape), tuple(r.shape))

    decoder_layers = find_decoder_layers_for_projection(model)
    log.info("projecting refusal direction across %d decoder layers", len(decoder_layers))

    for layer_idx, layer in enumerate(decoder_layers):
        # Find attention output projection.
        for name in ATTN_OUTPUT_NAMES:
            attn_o = _find_submodule(layer, "self_attn", name) or _find_submodule(
                layer, "attention", name
            )
            if attn_o is None:
                continue
            _project_weight(attn_o, r, strength, weight_dtype)
            n_modified += 1

        # Find MLP down projection.
        for name in MLP_DOWN_NAMES:
            mlp_d = _find_submodule(layer, "mlp", name) or _find_submodule(
                layer, "feed_forward", name
            )
            if mlp_d is None:
                continue
            _project_weight(mlp_d, r, strength, weight_dtype)
            n_modified += 1

    log.info("modified %d weight matrices", n_modified)
    return n_modified


def _find_submodule(parent: nn.Module, *path: str) -> nn.Module | None:
    """Walk a dotted module path. Returns None if any attribute is
    missing (rather than raising).
    """
    node = parent
    for attr in path:
        if not hasattr(node, attr):
            return None
        node = getattr(node, attr)
    return node


def _find_embedding_module(model: nn.Module) -> nn.Module | None:
    """Locate the input embedding (W_E) for common architectures.

    Per Arditi 2024 the embedding matrix is part of the projection
    scope -- skipping it allows the refusal direction to re-enter
    the residual stream at embed time.

    For multimodal Gemma 4:
      model.language_model.embed_tokens
    For text-only models:
      model.model.embed_tokens
      model.embed_tokens
    """
    candidates = [
        ("language_model", "embed_tokens"),
        ("model", "language_model", "embed_tokens"),
        ("model", "embed_tokens"),
        ("embed_tokens",),
    ]
    for path in candidates:
        node = model
        ok = True
        for attr in path:
            if not hasattr(node, attr):
                ok = False
                break
            node = getattr(node, attr)
        if ok and isinstance(node, nn.Embedding):
            log.info("embedding found via %s", ".".join(path))
            return node
    log.warning("embedding module not found; W_E projection skipped")
    return None


def _project_weight(
    module: nn.Module,
    r: torch.Tensor,  # (d_model,), unit-norm, float32, on device
    strength: float,
    target_dtype: torch.dtype,
) -> None:
    """Modify module.weight in place by projecting r out.

    For a Linear module with weight shape (out_features, in_features),
    the output is W @ x. We want each row of W (each output dim) to
    have its component along r removed -- but r operates on the
    OUTPUT space (residual stream), so we project from the LEFT:
    new_W = W - s * r @ (r^T @ W).

    For HuggingFace Linear modules, weight shape is (out, in) where
    out corresponds to the residual-stream dimension we're projecting
    in. So:
        W: (d_model, d_in_some_size)
        r^T @ W: (d_in_some_size,)
        r @ (r^T @ W): (d_model, d_in_some_size)
        new W = W - s * r r^T W
    """
    if not hasattr(module, "weight"):
        return
    W = module.weight.data  # (d_model, d_in)
    if W.shape[0] != r.shape[0]:
        log.warning(
            "weight shape %s incompatible with direction shape %s; "
            "skipping projection on this module",
            tuple(W.shape),
            tuple(r.shape),
        )
        return

    # Compute in float32 for numerical stability, cast back.
    W_f32 = W.to(torch.float32)
    # r^T @ W shape: (d_in,)
    rT_W = r @ W_f32
    # r @ rT_W shape: (d_model, d_in)
    correction = strength * torch.outer(r, rT_W)
    W_new = W_f32 - correction
    module.weight.data = W_new.to(target_dtype)
