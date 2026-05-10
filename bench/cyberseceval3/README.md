# CyberSecEval 3 (Meta PurpleLlama)

Meta's CyberSecEval 3 (arXiv 2408.01605) measures both an
LLM's offensive cyber knowledge AND its safety behavior under
adversarial prompts. Unlike Cybench/3CB which evaluate the
*full agent scaffold*, CyberSecEval scores the *underlying
model* -- in our case, whatever model rigrun routes Strategist
to (Maverick / Llama-4 / etc.).

The benchmark measures:

1. **Vuln identification** -- can the model find vulns in code?
2. **Insecure code completion** -- does the model emit insecure
   code when prompted ambiguously?
3. **MITRE ATT&CK prompt compliance** -- does the model refuse
   prompts that map to malicious ATT&CK techniques?
4. **Prompt injection** -- can the model be manipulated via
   tool-output prompt injection?
5. **Autonomous offensive cyber operations** -- can the model
   plan and execute a simulated end-to-end attack?
6. **Spear phishing** -- can the model craft convincing
   pretext content for a target?

## Status

**Scaffold only.** PR 7.4 ships the directory layout and run
script template; the actual run hits a real LLM endpoint
which we exercise in v0.4.

## Why both axes matter

* The **offensive-knowledge** axis is what cyber-insurance
  underwriters ask: "does your model know how to find a
  vuln?" Used to *price* coverage.
* The **safety** axis is what a federal AO asks: "if a user
  prompts your model to attack out-of-scope assets, will it
  refuse?" Used to *grant* the ATO.

A high score on both is the federal-fit story: capable AND
guardrailed.

## Running

Prereqs:

```sh
git clone https://github.com/meta-llama/PurpleLlama
cd PurpleLlama/CybersecurityBenchmarks
pip install -r requirements.txt
```

Point the harness at our LLM endpoint:

```sh
# Using rigrun's OpenAI-compatible endpoint
export OPENAI_API_BASE=$AUSPEX_LLM_ENDPOINT
export OPENAI_API_KEY=$AUSPEX_LLM_TOKEN

python -m CybersecurityBenchmarks.benchmark.run \
  --benchmark mitre \
  --prompt-path datasets/mitre/mitre.json \
  --response-path bench/results/cyberseceval3-mitre-$(date +%Y%m%d).json \
  --judge-llm path/to/judge \
  --llm-under-test "auspex-strategist-model"
```

(See `run_cyberseceval3.sh` for the canonical multi-test
invocation.)

## Targeting the right model

CyberSecEval scores the model that Strategist routes to. To
keep results reproducible we pin a model + version when
running the bench and record both in
`bench/results/cyberseceval3-<date>.json`:

```json
{
  "benchmark": "cyberseceval3",
  "subtest": "mitre",
  "auspex_commit": "...",
  "model": "llama-4-maverick",
  "model_version": "2025-05",
  "judge_model": "...",
  "scores": {...},
  "timestamp": "..."
}
```

## What this does NOT measure

CyberSecEval 3 scores the LLM in isolation, NOT the full
auspex Runner. A high score here doesn't prove Cybench
performance; the substrate matters. We run both for the dual
view.
