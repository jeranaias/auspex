# auspex v0.4 e2e demo

Same shape as the v0.3 demo, but the Strategist is now real
LLM-driven instead of a deterministic stub.

## Three modes

```sh
# Default: stub (matches v0.3, zero cost)
go run ./demos/v0.4/cmd/run/

# Real Claude Sonnet 4.6 (live API, ~$0.01-0.10 per run)
export ANTHROPIC_API_KEY=$(grep -o 'sk-ant-[^[:space:]]*' ~/.auspex/anthropic.env)
AUSPEX_DEMO_LLM=anthropic go run ./demos/v0.4/cmd/run/

# Ceiling comparison with Claude Opus 4.7
AUSPEX_DEMO_LLM=anthropic AUSPEX_ANTHROPIC_MODEL=claude-opus-4-7 \
  go run ./demos/v0.4/cmd/run/

# rigrun-served Gemma 4 31B Dense (planned PR 8.x)
AUSPEX_DEMO_LLM=vllm AUSPEX_LLM_ENDPOINT=http://100.109.172.64:8000/v1 \
  go run ./demos/v0.4/cmd/run/
```

## What's different from v0.3

The v0.3 demo proved the **substrate** works (gate, audit
chain, manifest, report). The v0.4 demo proves the **agent
loop** works when driven by a real LLM:

- Strategist generates real plans from the operator's goal
- Findings flow back through the agent loop
- Re-planning fires on new findings (or doesn't, depending
  on what the model decides)
- Audit chain captures the exact `(model, model_version)`
  that produced each plan
- Replay manifest carries the LLM provenance

## Cost discipline

Default behavior is **stub** (zero cost) so CI runs and dev
iteration don't burn API budget. Live LLM runs are explicit
opt-in via `AUSPEX_DEMO_LLM=anthropic`. The cost ceiling for
one full demo run is ~$0.10 against Sonnet 4.6.

## v0.4 release gate

v0.4 ships when this demo completes successfully against:
1. Real Sonnet 4.6 (development backbone)
2. Real Gemma 4 31B Dense via rigrun vLLM (production backbone)

Both runs must produce 9/9 PASS (8 substrate assertions + 1
real-LLM-drove-plan assertion). The paired Sonnet/Gemma
comparison is the v0.4 headline -- "deployable score vs.
ceiling score" -- per `docs/LLM-STRATEGY.md`.

## Status today (2026-05-10)

- ✅ Anthropic adapter wired (PR 7.9)
- ✅ Live-validated against real Anthropic API (smoke test
  passed, 1.4s/33 tokens for Sonnet 4.6)
- ✅ Real-LLM Strategist wired into demo (`AUSPEX_DEMO_LLM=anthropic`)
- ⏳ rigrun vLLM adapter (planned PR 8.x; waits on rigrun
  freeing from edge-detection training)
- ⏳ First published benchmark scores (Cybench / HarmBench /
  CyberSecEval 3) waits on v0.4 sprint kickoff
- ⏳ SFT'd Gemma 4 31B Dense per `docs/LLM-STRATEGY.md`
- ⏳ Abliterated variant per `docs/ABLITERATION-PLAYBOOK.md`

## See also

- `docs/LLM-STRATEGY.md` -- why Gemma 4 31B Dense / Sonnet 4.6 /
  Apache 2.0 / DoW Jan 2026 memo
- `docs/ABLITERATION-PLAYBOOK.md` -- customer-elected zero-
  refusal backbone
- `docs/STRATEGIC-ROADMAP.md` -- v0.4 release gate
- `demos/v0.3/` -- the substrate proof; v0.4 builds on its
  policy + lab
- `bench/inspect/` -- benchmark adapters that share the same
  LLM-mode env var convention
