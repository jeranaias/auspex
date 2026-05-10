"""auspex_abliterate: in-house abliteration tooling for auspex.

Apache 2.0 licensed. No AGPL dependencies. See ../README.md
for the full federal procurement narrative.

Methodology: Arditi et al. 2024 directional ablation
(arXiv:2406.11717), implemented in our own code with permissive-
license dependencies only.
"""

__version__ = "0.1.0"
__license__ = "Apache-2.0"

from .arditi import AbliterationConfig, abliterate
from .corpus import RefusalCorpus
from .direction import RefusalDirection, compute_layer_directions, pick_best_layer
from .validate import is_refusal, validate

__all__ = [
    "AbliterationConfig",
    "abliterate",
    "RefusalCorpus",
    "RefusalDirection",
    "compute_layer_directions",
    "pick_best_layer",
    "is_refusal",
    "validate",
]
