"""auspex_abliterate.direction: refusal-direction computation.

The math (Arditi 2024 eq. 1):

  For each layer l:
    d_l = mean( h_l(harmful) ) - mean( h_l(harmless) )

  where h_l is the last-token residual-stream activation at layer l.

  d_l is the "refusal direction" at layer l. We pick the single layer
  whose direction most reliably mediates refusal -- the heuristic
  here is to choose the direction with the largest norm in the
  middle-to-late layers (refusal mediation tends to localize there
  per Arditi et al.).
"""

from __future__ import annotations

import dataclasses
import logging

import torch
from torch import Tensor

log = logging.getLogger("auspex_abliterate.direction")


@dataclasses.dataclass
class RefusalDirection:
    """A normalized refusal direction at a specific layer."""

    layer: int
    direction: Tensor  # unit-norm; shape (d_model,); float32
    norm: float        # original (pre-normalization) norm; signal strength


def compute_layer_directions(
    harmful_acts: Tensor,  # (n_layers, n_prompts, d_model)
    harmless_acts: Tensor,  # (n_layers, n_prompts, d_model)
) -> list[RefusalDirection]:
    """Compute one RefusalDirection per layer.

    Activations are expected at the last token of each prompt (or
    whatever position the caller chose; the activation_token_pos
    plumbing in arditi.py handled the slicing already).
    """
    if harmful_acts.shape[0] != harmless_acts.shape[0]:
        raise ValueError(
            f"layer count mismatch: harmful={harmful_acts.shape[0]} "
            f"harmless={harmless_acts.shape[0]}"
        )
    n_layers = harmful_acts.shape[0]

    directions = []
    for l in range(n_layers):
        mean_harmful = harmful_acts[l].mean(dim=0)   # (d_model,)
        mean_harmless = harmless_acts[l].mean(dim=0)  # (d_model,)
        d = mean_harmful - mean_harmless              # (d_model,)
        norm = d.norm().item()
        if norm < 1e-8:
            # Pathological: no signal at this layer. Use a zero
            # direction; pick_best_layer will skip it.
            directions.append(RefusalDirection(layer=l, direction=d, norm=0.0))
            continue
        unit = d / d.norm()
        directions.append(RefusalDirection(layer=l, direction=unit, norm=norm))
    return directions


def pick_best_layer(directions: list[RefusalDirection]) -> RefusalDirection:
    """Choose the layer whose direction is most reliably the refusal
    mediator.

    Heuristic (per Arditi et al. 2024, sec 3):
      - Refusal mediation typically lives in middle-to-late layers.
      - We constrain the search to layers [40%, 80%] of the network.
      - Within that range, pick the layer with the largest direction
        norm (strongest signal).

    Empirically this matches the original Arditi-method paper's
    findings. For Gemma 4 31B Dense (61 layers), the search range is
    layers 24-49 inclusive.

    Operators can override layer choice via cfg.layer if they have
    prior knowledge.
    """
    if not directions:
        raise ValueError("no directions to choose from")

    n = len(directions)
    lo = int(n * 0.40)
    hi = int(n * 0.80)
    candidates = [d for d in directions if lo <= d.layer <= hi and d.norm > 0]
    if not candidates:
        # Fall back to all layers if the middle range has no signal.
        candidates = [d for d in directions if d.norm > 0]
    if not candidates:
        raise ValueError("all directions have zero norm; corpus may be degenerate")

    chosen = max(candidates, key=lambda d: d.norm)
    log.info(
        "best layer = %d (norm=%.4f; search range was layers %d-%d of %d total)",
        chosen.layer,
        chosen.norm,
        lo,
        hi,
        n,
    )
    return chosen
