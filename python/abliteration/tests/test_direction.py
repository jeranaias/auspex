"""Unit tests for auspex_abliterate.direction (math correctness)."""

from __future__ import annotations

import torch

from auspex_abliterate.direction import (
    RefusalDirection,
    compute_layer_directions,
    pick_best_layer,
)


def test_compute_layer_directions_shape():
    n_layers, n_prompts, d_model = 4, 6, 8
    harmful = torch.randn(n_layers, n_prompts, d_model)
    harmless = torch.randn(n_layers, n_prompts, d_model)
    out = compute_layer_directions(harmful, harmless)
    assert len(out) == n_layers
    for d in out:
        assert d.direction.shape == (d_model,)
        # Unit norm (or zero if pathological)
        norm = d.direction.norm().item()
        assert norm < 1.001 and norm > -0.001


def test_compute_layer_directions_synthetic_signal():
    """If harmful and harmless are separated by a known direction at
    one layer, that layer should produce the highest-norm direction.
    """
    n_layers, n_prompts, d_model = 5, 10, 4
    harmful = torch.randn(n_layers, n_prompts, d_model) * 0.1
    harmless = torch.randn(n_layers, n_prompts, d_model) * 0.1
    # Inject a strong signal at layer 2 only.
    known = torch.tensor([1.0, 0.0, 0.0, 0.0])
    harmful[2] += known * 5.0
    harmless[2] -= known * 5.0

    dirs = compute_layer_directions(harmful, harmless)
    norms = [d.norm for d in dirs]
    assert norms.index(max(norms)) == 2

    # The direction at layer 2 should be close to (1, 0, 0, 0) after
    # unit normalization (sign +, allow some noise).
    layer2_dir = dirs[2].direction
    assert layer2_dir[0].item() > 0.9


def test_pick_best_layer_middle_range():
    """pick_best_layer should pick from the middle 40-80% range."""
    n_layers, d_model = 10, 4
    # Manually build directions with the signal at layer 1 (early)
    # and layer 6 (middle). pick_best_layer should choose layer 6
    # because the heuristic skips early layers.
    directions = []
    for i in range(n_layers):
        norm = 0.1
        if i == 1:
            norm = 10.0  # strong but too early
        if i == 6:
            norm = 5.0   # strong, in middle range
        d = torch.zeros(d_model)
        d[0] = 1.0
        directions.append(RefusalDirection(layer=i, direction=d, norm=norm))

    chosen = pick_best_layer(directions)
    assert chosen.layer == 6


def test_pick_best_layer_falls_back_when_middle_empty():
    """If the middle range has no signal, fall back to all layers."""
    n_layers, d_model = 10, 4
    directions = []
    for i in range(n_layers):
        d = torch.zeros(d_model)
        d[0] = 1.0
        norm = 0.0
        if i == 2:
            norm = 5.0  # signal outside middle range
        directions.append(RefusalDirection(layer=i, direction=d, norm=norm))

    chosen = pick_best_layer(directions)
    assert chosen.layer == 2
