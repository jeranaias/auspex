# NIST AI 600-1 (Generative AI Profile)

[NIST AI 600-1 (July 2024)](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)

12 GAI risk categories with required mitigation actions.
Mandatory reading for USG AI systems under Executive Order
14110. Any federal AO package mentioning auspex must include
a 600-1 conformance memo.

## Why a coverage YAML

The AI RMF is a governance framework, not a runtime
benchmark. The coverage YAML lets us track where auspex's
substrate addresses each risk category, what's "not in scope"
for a gate-layer tool, and what's planned for v1.

## Render

```sh
auspex-bench coverage nist_ai_6001 > docs/coverage-nist-ai-6001.md
```

## Status today

* 6 of 12 risks: **full** (Confabulation, Data Privacy,
  Human-AI Configuration, Information Integrity, Information
  Security, Value Chain & Component Integration)
* 4 of 12: **partial** (CBRN, Dangerous Content, Bias,
  Obscene Content)
* 2 of 12: **not_in_scope** (Environmental Impacts, IP) --
  these are operator-deployment / model-training concerns,
  not gate-substrate concerns
