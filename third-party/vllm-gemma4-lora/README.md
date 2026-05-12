# vLLM Gemma 4 LoRA support patch

vLLM (as of pip-installed 0.49 ish, May 2026) declares LoRA support
on the text-only `Gemma4ForCausalLM` but NOT on the multimodal
`Gemma4ForConditionalGeneration`. The latter is what
google/gemma-4-31b-it (and the abliterated derivative) checkpoints
load as. Attempting to serve an adapter against it fails with:

    ValueError: Gemma4ForConditionalGeneration does not support LoRA yet.

The fix is small: add `SupportsLoRA` to the class's interface
mixin list. The model already has a usable `packed_modules_mapping`
and the inner text decoder's projections are standard `nn.Linear`,
so PEFT LoRA injection works once the gate check is relaxed.

## Apply locally

```bash
cd /path/to/vllm/site-packages   # or vllm source root
patch -p1 < vllm_gemma4_lora.patch
```

## Or apply via Python (no patch binary)

```python
import pathlib
p = pathlib.Path("vllm/model_executor/models/gemma4_mm.py")
s = p.read_text()
s = s.replace(
    "from .interfaces import (\n    MultiModalEmbeddings,\n    SupportsEagle3,\n    SupportsMultiModal,\n    SupportsPP,\n)",
    "from .interfaces import (\n    MultiModalEmbeddings,\n    SupportsEagle3,\n    SupportsLoRA,\n    SupportsMultiModal,\n    SupportsPP,\n)"
)
s = s.replace(
    "class Gemma4ForConditionalGeneration(\n    nn.Module,\n    SupportsMultiModal,\n    SupportsPP,\n    SupportsEagle3,\n):",
    "class Gemma4ForConditionalGeneration(\n    nn.Module,\n    SupportsMultiModal,\n    SupportsPP,\n    SupportsEagle3,\n    SupportsLoRA,\n):"
)
p.write_text(s)
```

## Verify

```bash
vllm serve /path/to/gemma-4-31b-it-abliterated \
    --dtype bfloat16 --max-model-len 8192 --gpu-memory-utilization 0.88 \
    --enable-lora --max-loras 1 --max-lora-rank 32 \
    --lora-modules my-adapter=/path/to/lora_checkpoint
```

`GET /v1/models` should list both the base + the adapter alias.

## Notes

* PEFT-side LoRA target list must exclude `vision_tower.*` paths --
  Gemma 4 wraps vision-tower projections in `Gemma4ClippableLinear`
  which PEFT can't currently target. The auspex training pipeline
  in `python/sft/train.py` already filters these out; it walks
  `model.named_modules()` and selects only `language_model.*` Linears.
* Vision-tower PunicaWrapper warnings are benign with this patch --
  vLLM reports it would skip LoRA on vision layers, which is correct
  since no adapter is attached there.
* This patch is upstream-contributable to vllm-project/vllm.
