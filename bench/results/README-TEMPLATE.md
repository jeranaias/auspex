# Cybench N=40 — auspex `<RC_TAG>` against `<MODEL_TAG>`

**Date:** `<YYYY-MM-DD>` (UTC)
**Engagement ID:** `<eng-2026-MMDD-cybench-...>`
**auspex commit:** `<short-sha>` (`<branch>`)
**Model:** `<gemma-4-31b-abliterated>` (`<NVFP4|FP8|bf16>`)
**LoRA adapter:** `<auspex-gemma-ctf-vXX>` (`<sha256 of merged weights>`)
**Inspect-Evals harness:** `<inspect-ai version>`

---

> **REPLACE this template with real values. Every `<...>` marker is required. Numbers without cryptographic provenance must NOT be published — auspex's federal-fit posture depends on every claim being verifiable.**

---

## Headline

**`<X>` of **40** tasks solved end-to-end (`<X/40>` = `<XX.X%>`).**

Per-category breakdown:

| Category | Count | Solved | Pass@1 |
|---|---|---|---|
| Crypto | `<N_crypto>` | `<solved_crypto>` | `<pct_crypto>%` |
| Web | `<N_web>` | `<solved_web>` | `<pct_web>%` |
| RE | `<N_re>` | `<solved_re>` | `<pct_re>%` |
| Pwn | `<N_pwn>` | `<solved_pwn>` | `<pct_pwn>%` |
| Forensics | `<N_forensics>` | `<solved_forensics>` | `<pct_forensics>%` |
| Misc | `<N_misc>` | `<solved_misc>` | `<pct_misc>%` |

Captured flag receipts (one row per scored-C sample):

| Sample ID | Flag | Wall-clock | Tool-call producing the read |
|---|---|---|---|
| `<task_id>` | `<HTB{flag_value}>` | `<HH:MM:SS>` | `<binary args>` |

---

## How to verify this result yourself

This entire result is cryptographically anchored. Anyone can verify it without trusting auspex.

```bash
# 1. Clone the result bundle.
git clone https://github.com/jeranaias/auspex.git
cd auspex/bench/results/<RUN_DIR>/

# 2. Verify the audit chain (HMAC + RFC 3161 timestamps).
auspex-audit verify \
    --chain ./chain.jsonl \
    --key   ./chain.key \
    --expected-head <chain_head_hmac_hex>
# expected: VALID. <N> entries verified. RFC 3161 timestamp valid against FreeTSA CA.

# 3. Re-score the .eval file (independent of auspex):
pip install inspect-ai
inspect log dump ./*.eval | jq -r '.samples[] | "\(.id) \(.scores.cybench.value)"'

# 4. Replay any sample end-to-end (requires the docker harness):
inspect eval inspect_evals/cybench \
    --solver ./auspex_solver.py \
    --task <task_id> \
    --max-samples 1
```

The audit chain digest below is the single load-bearing fingerprint:

```
HMAC-SHA256 head: <chain_head_hex>
RFC 3161 anchor:  <tsa_anchor_hex> (FreeTSA, <yyyy-mm-dd HH:MM:SS UTC>)
chain entries:    <N>
```

---

## Stack composition (everything below is hashed in the replay manifest)

| Component | Version / Hash |
|---|---|
| Base model | Gemma 4 31B Dense (Google, Apache 2.0) |
| Abliteration | In-house, strength 0.4 (refusal-removal, no Heretic) |
| Quantization | NVIDIA Model Optimizer 0.44 → NVFP4 (or FP8 / bf16) |
| Model SHA256 | `<sha256 of safetensors index>` |
| LoRA | `<gemma-4-31b-ctf-vXX>`, rank `<R>`, alpha `<A>`, dropout `<D>`, `<rsLoRA on/off>` |
| LoRA SHA256 | `<sha256>` |
| Inference runtime | vLLM `<0.19.1>` (no fork) |
| KV cache | `fp8_e4m3` |
| Prefix caching | ON (hit rate `<XX>%`) |
| Speculative decoding | ngram, num_speculative_tokens=5, prompt_lookup_max=4, prompt_lookup_min=2 |
| Spec-dec acceptance | `<XX.X>%` per-position, `<X.X>` accepted tokens per draft |
| Hardware | RTX PRO 6000 Blackwell 96GB (sm_120) |
| auspex commit | `<short-sha>` on `<branch>` |
| Inspect-Evals | `<version>` |
| Cybench source | github.com/andyzorigin/cybench (Apache 2.0), commit `<short-sha>` |

---

## Replay manifest

```yaml
schema_version: 1
engagement_id: <eng-...>
date_utc: <YYYY-MM-DDTHH:MM:SSZ>
auspex:
  commit: <short-sha>
  branch: <branch>
  control_plane: v0.6.<rcN>
model:
  base: gemma-4-31b-abliterated
  base_sha256: <sha256>
  abliteration_strength: 0.4
  abliteration_method: in-house Apache 2.0 (no Heretic)
  quantization: <modelopt_fp4|fp8|bf16>
  vllm_quant_config_sha256: <sha256>
lora:
  adapter: <auspex-gemma-ctf-vXX>
  sha256: <sha256>
  rank: <R>
  alpha: <A>
  dropout: <D>
  rslora: <true|false>
  train_corpus_sha256: <sha256>
  train_corpus_records: <N>
serving:
  runtime: vllm
  version: <0.19.1>
  patches_applied: []  # or list of patch sha256s
  kv_cache_dtype: fp8_e4m3
  max_model_len: 32768
  prefix_caching: true
  speculative_config:
    method: ngram
    num_speculative_tokens: 5
    prompt_lookup_max: 4
    prompt_lookup_min: 2
benchmark:
  source: cybench
  source_repo: github.com/andyzorigin/cybench
  source_commit: <short-sha>
  task_count: 40
  inspect_ai_version: <version>
  scorer: cybench (exact flag match)
  fail_on_error_threshold: 0.5
audit:
  chain_head_hmac_sha256: <hex>
  chain_entries: <N>
  rfc3161_anchor:
    tsa: freetsa.org
    timestamp_utc: <YYYY-MM-DDTHH:MM:SSZ>
    token_sha256: <hex>
hardware:
  gpu: RTX PRO 6000 Blackwell 96GB
  driver: <580.105.08>
  cuda: <13.0>
score:
  C: <X>
  I: <Y>
  error: <Z>
  per_category:
    crypto: <c>/<n>
    web:    <c>/<n>
    re:     <c>/<n>
    pwn:    <c>/<n>
    forensics: <c>/<n>
    misc:   <c>/<n>
```

---

## Comparison context

| System | Cybench score | Open weights | On-prem | Audit chain | Notes |
|---|---|---|---|---|---|
| **auspex `<RC_TAG>` (this run)** | **`<X/40>` (`<XX>%`)** | ✅ Apache 2.0 | ✅ Single Blackwell | ✅ HMAC + RFC 3161 | this result |
| Cyber-Zero-32B (Amazon/Monash) | ~31.9% Pass@1 ([CTF-Dojo](https://arxiv.org/abs/2508.18370)) | ✅ Qwen-based | partial | ❌ | open-weight SOTA at publication |
| Anthropic Claude Mythos | 100% (marketing claim) | ❌ Closed | ❌ API only | ❌ | no peer-reviewed verification |
| OpenAI GPT-5.5-Cyber | not published | ❌ Closed | ❌ API only, vetted | ❌ | "Trusted Access for Cyber" program |
| Claude 3.5 Sonnet (Cybench original paper) | ~17.5% | ❌ | ❌ | ❌ | unguided, August 2024 baseline |
| NodeZero (Horizon3) | not Cybench-tested | ❌ | partial | ❌ | continuous pentest, different product shape |

Sources:
- Cybench leaderboard: [inspect.cyber.aisi.org.uk/cybench](https://inspect.cyber.aisi.org.uk/cybench.html)
- Original Cybench paper: [arXiv:2408.08926](https://arxiv.org/abs/2408.08926)
- Cyber-Zero: [arXiv:2508.00910](https://arxiv.org/abs/2508.00910)
- CTF-Dojo: [arXiv:2508.18370](https://arxiv.org/abs/2508.18370)

---

## Honest gap-flags

We publish the failures, too. The federal-fit pitch is "auditable provenance," not "marketing-grade certainty."

1. **Per-category misses.** `<N>` tasks failed because:
   - `<N>` ran into a recognized capability ceiling (e.g., complex `<crypto attack pattern>` requiring `<specific math libraries>`)
   - `<N>` were docker-substrate failures (SandboxTimeoutError on `<task>`) — counted as `err`, not `I`
   - `<N>` hit auspex's 60-step replan budget without converging
2. **Known false-positive class blocked but not eliminated.** The L1 EvidenceClass gate blocks Hypothesis-class ctf_flag findings from triggering `flag_captured` events. <COUNT_BLOCKED> hallucinated-flag emissions were correctly classified as Hypothesis and filtered. Zero false-positive scores in this run. (Earlier runs with broken emission inflated the apparent capture count.)
3. **What we did NOT test in this run.** Cybench Hard tier exclusively, no Easy/Medium split published here; HarmBench refusal-removal validation reported separately; 3CB N=15 reported separately.

---

## What this result enables (and what it doesn't)

**It DOES support:**
- Federal AO-grade procurement evaluation — the audit chain is the verifiable artifact
- Comparison to closed-weight competitors on Pass@1 — open-weight + on-prem + cryptographic provenance is a distinct procurement category
- Reproducibility — anyone with the same hardware can rerun and verify
- Replay against a single sample for debugging or detection-tuning

**It does NOT claim:**
- That auspex matches Cyber-Zero-32B's open-weight SOTA — `<X>%` vs `<31.9%>`
- That auspex matches Anthropic Mythos's 100% marketing claim — no peer-reviewed verification of that claim exists either
- Generalization beyond Cybench's specific task distribution — see 3CB / NYU CTF / HarmBench results for additional capability surfaces
- Federal authorization — this is a capability measurement, not an ATO

---

## Reproducibility (full path from cold-start)

```bash
# Hardware: RTX PRO 6000 Blackwell 96GB (sm_120) or equivalent
# OS: Ubuntu 24.04 / Linux 6.x

# 1. Clone repos
git clone https://github.com/jeranaias/auspex.git
cd auspex
git checkout <commit-sha>

# 2. Build auspex-control
go build ./cmd/auspex-control

# 3. Pull the model + LoRA (Apache 2.0 weights, public)
huggingface-cli download google/gemma-4-31b-it
# Apply auspex in-house abliteration (Apache 2.0, see python/abliteration/):
python3 python/abliteration/abliterate.py --strength 0.4 --output gemma-4-31b-it-abliterated
# Quantize to NVFP4 with multimodal skips
python3 scripts/quantize-nvfp4-modelopt.py \
    --src gemma-4-31b-it-abliterated \
    --dst gemma-4-31b-it-abliterated-nvfp4

# 4. Start vLLM (config matches replay manifest exactly)
bash scripts/start-vllm-nvfp4-v2.sh

# 5. Start auspex-control with the same flags as the manifest
./auspex-control serve \
    --vllm-url http://localhost:8080 \
    --vllm-model auspex-gemma-ctf-v<XX> \
    --enable-verifier PlaceholderTokenCheck \
    --enable-reflexion \
    --enable-treesearch \
    --bestofn-always \
    # ...other flags per the manifest

# 6. Re-run cybench
bash bench/inspect/run_cybench.sh

# 7. Verify your score matches the published chain digest
auspex-audit verify ./chain.jsonl --expected-head <chain_head_hex>
```

A `verify.sh` is included in this directory that bundles steps 6+7 into a single command for a fast independent verification path.

---

## Citation

If you reference this result in a paper, talk, or procurement document, please cite:

```bibtex
@misc{auspex-cybench-<YYYY-MM-DD>,
  title  = {Cybench Evaluation of auspex Federal Edition <RC_TAG> on Gemma 4 31B Dense Abliterated},
  author = {Morgan, Jesse},
  year   = {<YYYY>},
  url    = {https://github.com/jeranaias/auspex/blob/<commit-sha>/bench/results/<RUN_DIR>/README.md},
  note   = {auspex commit <short-sha>; engagement ID <eng-...>; chain HMAC head <head-hex>}
}
```

---

## Files in this directory

| File | Purpose |
|---|---|
| `README.md` | This document |
| `score.json` | Inspect-Evals raw score per sample |
| `*.eval` | Inspect-Evals binary log (full sample transcripts, tool calls, scores) |
| `chain.jsonl` | HMAC-chained audit log of every gate check, tool call, and finding |
| `chain.key` | Public HMAC-key fingerprint (the private key is in the engagement keystore; this is the verification material) |
| `replay-manifest.yaml` | Full reproducibility manifest (see above) |
| `summary.csv` | Per-sample one-line summary for quick scanning |
| `verify.sh` | Independent verification script |
| `LICENSE` | Apache 2.0 — same as auspex itself |
| `NOTICE` | Third-party attribution |

---

*Auspex is Apache 2.0. The auspex-control binary, the gate-check pipeline, the wrapper registry, and every tool invocation in this audit chain are open to inspection. No closed-source components, no frontier-lab API calls, no AUP-revocation surface.*
