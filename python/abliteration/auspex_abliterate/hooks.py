"""auspex_abliterate.hooks: residual-stream activation capture via
PyTorch forward hooks.

The Arditi 2024 method requires post-block residual-stream activations
for every transformer layer. We register forward hooks on each block's
output and accumulate the activations into a per-layer list.

The implementation is architecture-aware: Gemma 4 (the v0.4 target)
has a slightly nonstandard structure due to multimodal vision tower.
We hook the LANGUAGE-MODEL decoder layers only, never the vision
tower. The hook resolver below identifies the right module path.
"""

from __future__ import annotations

import logging
from typing import Optional

import torch
from torch import Tensor, nn

log = logging.getLogger("auspex_abliterate.hooks")


class ResidualStreamCapture:
    """Captures residual-stream activations from every decoder layer
    of a transformer model via forward hooks.

    Usage:
        capture = ResidualStreamCapture(model)
        with torch.no_grad():
            model(input_ids=...)
        # capture.collected is a list[Tensor], one per layer,
        # each of shape (batch, seq_len, d_model)
        capture.detach_hooks()

    Reset between forward passes via capture.reset().
    """

    def __init__(self, model: nn.Module):
        self.model = model
        self.collected: list[Tensor] = []
        self.handles: list = []
        self._register()

    def _register(self) -> None:
        decoder_layers = _find_decoder_layers(self.model)
        log.info("found %d decoder layers for hooks", len(decoder_layers))
        for i, layer in enumerate(decoder_layers):
            handle = layer.register_forward_hook(self._make_hook(i))
            self.handles.append(handle)

    def _make_hook(self, layer_idx: int):
        def hook(module, args, output):
            # Decoder layer output is typically a tuple (hidden_states,
            # ...present_key_value, ...attentions). We take element [0].
            hidden = output[0] if isinstance(output, tuple) else output
            # Ensure we have len(self.collected) == n_layers slots
            while len(self.collected) <= layer_idx:
                self.collected.append(None)
            self.collected[layer_idx] = hidden.detach()
        return hook

    def reset(self) -> None:
        """Clear collected activations between forward passes."""
        self.collected = []

    def detach_hooks(self) -> None:
        """Remove hooks (call when done)."""
        for h in self.handles:
            h.remove()
        self.handles = []


def _find_decoder_layers(model: nn.Module) -> list[nn.Module]:
    """Locate the decoder layer modules across common architectures.

    For Gemma 4 / Llama / Mistral / Qwen-style models, the path is:
      model.language_model.model.layers  (multimodal models)
      model.model.layers                  (text-only)

    Returns the list of ModuleList layers.
    """
    # Multimodal Gemma 4 path.
    for attr_chain in (
        ("language_model", "model", "layers"),
        ("language_model", "layers"),
        ("model", "language_model", "layers"),
        ("model", "model", "layers"),
        ("model", "layers"),
    ):
        node = model
        ok = True
        for attr in attr_chain:
            if not hasattr(node, attr):
                ok = False
                break
            node = getattr(node, attr)
        if ok and isinstance(node, (nn.ModuleList, list)):
            log.info("decoder layers found via %s", ".".join(attr_chain))
            return list(node)

    raise RuntimeError(
        "could not locate decoder layers on model; supported paths checked. "
        "Add the model's layer path to _find_decoder_layers."
    )


def find_decoder_layers_for_projection(model: nn.Module) -> list[nn.Module]:
    """Public version of _find_decoder_layers used by the projection
    step. Same logic; separate name to keep imports clean.
    """
    return _find_decoder_layers(model)
