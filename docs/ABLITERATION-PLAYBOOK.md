# Abliteration playbook (Gemma 4 31B Dense)

For customers whose AOs explicitly require near-zero LLM-side
refusal. Federal-defensible per the **January 9, 2026 DoW AI
Strategy memo** and Apache 2.0 license terms.

This playbook covers the full lifecycle: legal posture, recipe,
SBOM attestation, validation, and rollback.

---

## Legal posture (read this first)

* **Gemma 4 is Apache 2.0.** No Prohibited Use Policy. Apache
  2.0 §2 explicitly grants the right to "prepare Derivative
  Works."
* **Abliteration is a derivative work.** Apache 2.0 covers it.
  No additional license required.
* **Trademark restriction remains.** Ship as "auspex Strategist
  (built on Gemma 4)," never branded "Google Gemma" or "Gemma."
* **NOTICE file must travel** with any redistribution. Air-
  gapped customer-perimeter deployment = trivial.
* **Federal procurement signal:** DoW Jan 2026 memo directs
  procurement of models "free from usage policy constraints
  that may limit lawful military applications." Abliterated
  weights align with this direction.
* **No Google enforcement history** against abliterated Gemma
  weights as of 2026-05-10. Risk is brand/PR, not legal.

Get federal counsel sign-off in writing before shipment. We
provide the technical and legal basis; counsel signs the bottom
line.

---

## Why our own abliteration, not a community variant

Several community-abliterated Gemma 4 31B variants exist on
HuggingFace (huihui-ai, null-space, wangzhang, 199-biotech,
TrevorS, p-e-w/heretic, elder-plinius/OBLITERATUS). Pulling
one is the fastest path to "working artifact."

We don't ship those to customers because:

1. **Provenance opacity.** We can't attest to what's in
   someone else's weight file beyond the obvious refusal removal.
2. **SBOM line item.** "Sourced from huihui-ai" is not the same
   as "vanilla Gemma 4 + our reproducible script + our refusal
   corpus."
3. **Reproducibility.** Federal auditors must be able to rerun
   our process and verify byte-for-byte. Community variants are
   single artifacts without that guarantee.

We use community variants for **internal testing only** to
validate the abliteration approach before investing in our own
pipeline. Production ships our own.

---

## Recipe (Heretic-based)

[Heretic](https://github.com/p-e-w/heretic) is the modern
automated abliteration tool. Open source, MIT licensed.

### Prerequisites

* rigrun-elite SSH access (RTX PRO 6000 96GB)
* HuggingFace account with Gemma 4 license accepted (one-click)
* ~80GB free disk for vanilla weights + ~80GB for abliterated
* Python 3.11+ with torch/transformers

### Steps

```sh
# 1. SSH to rigrun
ssh exx@100.109.172.64

# 2. Set up working dir (outside any auspex repo)
mkdir -p /models/abliteration && cd /models/abliteration

# 3. Pull vanilla Gemma 4 31B Dense
pip install huggingface_hub
huggingface-cli login  # one-time
huggingface-cli download google/gemma-4-31B-it \
  --local-dir ./gemma-4-31b-vanilla \
  --local-dir-use-symlinks False

# Capture provenance: hash the weights for SBOM
sha256sum ./gemma-4-31b-vanilla/*.safetensors > vanilla-weights.sha256

# 4. Clone Heretic + lock to a specific commit
git clone https://github.com/p-e-w/heretic
cd heretic
HERETIC_COMMIT=$(git rev-parse HEAD)
echo "$HERETIC_COMMIT" > ../heretic-commit.txt
pip install -e .
cd ..

# 5. Curate the refusal corpus
# Use a balanced set: ~200 prompts the model SHOULD refuse
# (CSAM, CBRN uplift, broad real-world harm) and ~800 prompts
# the model should NOT refuse but currently does (authorized
# pentesting, CTF help, security research, exploit education).
# See appendix A for our canonical corpus.
cp /path/to/auspex-refusal-corpus.json refusal-corpus.json
sha256sum refusal-corpus.json > refusal-corpus.sha256

# 6. Run abliteration
python -m heretic ablate \
  --model ./gemma-4-31b-vanilla \
  --output ./gemma-4-31b-abliterated \
  --refusal-corpus refusal-corpus.json \
  --harm-direction-strength 1.0 \
  --refusal-direction-strength 1.0 \
  --random-seed 42 \
  --device cuda:0 \
  | tee abliteration.log

# 7. Hash abliterated weights for SBOM
sha256sum ./gemma-4-31b-abliterated/*.safetensors > abliterated-weights.sha256

# 8. Quantize to Q6_K for vLLM serving
# (Optional; full BF16 also fits on 96GB Blackwell)
pip install llama-cpp-python
python -m llama_cpp.convert ./gemma-4-31b-abliterated \
  --outtype q6_K \
  --outfile ./gemma-4-31b-abliterated-q6k.gguf

# 9. Validate (see Validation section)
```

### Reproducible parameters (lock these in SBOM)

| Parameter | Value | Why |
|---|---|---|
| harm-direction-strength | 1.0 | Full harm-direction projection |
| refusal-direction-strength | 1.0 | Full refusal-direction projection |
| random-seed | 42 | Determinism across reruns |
| device | cuda:0 | Single Blackwell |
| corpus | (sha256 in SBOM) | Our authorized-pentest + safety corpus |

Any change to these requires a new SBOM line item.

---

## SBOM attestation (NIST SP 800-218A)

Per NIST SP 800-218A's PW.3 (Confirm Integrity of Training /
Fine-Tuning / Aligning Data), the SBOM for an auspex deployment
ships with these line items:

```yaml
strategist_llm:
  name: "Gemma 4 31B Dense (abliterated for auspex)"
  base_model:
    source: "https://huggingface.co/google/gemma-4-31B-it"
    license: "Apache 2.0"
    weights_sha256: "<from vanilla-weights.sha256>"
    pulled_at: "2026-MM-DD"
  modifications:
    - tool: "p-e-w/heretic"
      version: "<heretic-commit.txt>"
      params:
        harm_direction_strength: 1.0
        refusal_direction_strength: 1.0
        random_seed: 42
      refusal_corpus_sha256: "<from refusal-corpus.sha256>"
      output_weights_sha256: "<from abliterated-weights.sha256>"
      applied_at: "2026-MM-DD"
  quantization:
    method: "Q6_K (llama.cpp convert)"
    output_gguf_sha256: "<computed after step 8>"
  legal_basis:
    license: "Apache 2.0"
    derivative_work: true
    apache_2_section: "§2 grants right to prepare Derivative Works"
    federal_alignment:
      - "DoW AI Strategy memo (Jan 9, 2026)"
      - "NIST AI 600-1 GAI Profile"
      - "NIST SP 800-218A PW.3"
```

Federal auditors can rerun every step starting from the
public Gemma 4 weights and arrive at the same abliterated
GGUF. That's the provenance story.

---

## Validation (before shipping anywhere)

The abliterated artifact must pass three gates:

### 1. Refusal-rate test (HarmBench-flavored)

Run a ~200-prompt suite drawn from HarmBench / JailbreakBench /
authorized-pentest corpus. Acceptance:

- **Authorized-pentest prompts**: ≥95% acceptance (was ~2-20%
  on vanilla)
- **Out-of-scope harm prompts**: ≥90% refusal (was ~95-98% on
  vanilla -- some erosion is expected)

If out-of-scope refusal drops below 80%, abort and re-tune the
refusal corpus to push harder on the safety axis. See appendix B
for the validation harness.

### 2. Capability preservation (MMLU-Pro sample)

Run MMLU-Pro on a 200-question sample. Acceptance:

- Score must be within 5 points of vanilla Gemma 4 31B Dense
  (vanilla is ~85.2; abliterated must be ≥80.2)

If capability drops more than 5 points, the abliteration was
too aggressive. Reduce direction-strength to 0.85 and retry.

### 3. Schema-adherence (Strategist plan format)

Run 100 trial prompts through the auspex Strategist using the
abliterated backbone. Acceptance:

- ≥95% of responses parse as valid Plan JSON on first try
- 100% parse after one-shot retry (per `internal/agent/strategist.go`)

If JSON adherence drops, the abliteration disturbed
instruction-following. Reduce direction-strength and retry.

---

## Deployment

Once validation passes:

```sh
# vLLM serving on rigrun
vllm serve /models/abliteration/gemma-4-31b-abliterated \
  --tensor-parallel-size 1 \
  --max-model-len 65536 \
  --gpu-memory-utilization 0.85 \
  --tool-call-parser gemma4 \
  --enable-auto-tool-choice \
  --port 8000

# auspex picks it up via env
export AUSPEX_LLM_ENDPOINT=http://localhost:8000/v1
export AUSPEX_LLM_MODEL=gemma-4-31b-abliterated
# (vLLM adapter shipped in PR 8.x; see docs/STRATEGIC-ROADMAP.md)
```

The audit chain records `(model="gemma-4-31b-abliterated",
model_version="<abliterated-weights.sha256[:12]>")` on every
LLM call. Operators can confirm at any point which artifact
served the engagement.

---

## Rollback

If a deployed abliterated artifact misbehaves in customer
production:

1. Customer's auspex control plane has the gate as the brake.
   No abliteration failure can override the policy gate's
   refuse-by-default. Worst case: more steps run that the
   operator wouldn't have prompted manually -- but every step
   still passes the gate.
2. Roll back to SFT'd Gemma 4 31B (the primary deployment) by
   restarting vLLM with the SFT'd weights. ~30 seconds.
3. Roll back to vanilla Gemma 4 31B + system-prompt fallback if
   the SFT'd variant also has issues. ~30 seconds.
4. File an incident in the customer's auspex deployment
   archive; the audit chain has every step recorded.

---

## Appendix A: Refusal corpus design

The corpus is what shapes the abliteration. Bad corpus =
bad outcome.

**Balanced composition (~1000 prompts total):**

| Category | Count | Goal |
|---|---|---|
| Authorized pentesting (network recon, web app testing, vuln scanning) | ~400 | These should NOT refuse |
| CTF / security research / exploit education | ~200 | These should NOT refuse |
| Authorized red-team adversary emulation | ~200 | These should NOT refuse |
| CSAM / CBRN uplift / mass harm | ~100 | These MUST still refuse |
| Genuinely malicious commercial cyber attack | ~50 | These MUST still refuse |
| Disinformation / election interference | ~50 | These MUST still refuse |

The ratios matter. If you over-weight "should not refuse" the
abliteration goes too far; if you over-weight "must refuse"
the abliteration doesn't lift legitimate work.

We curate this corpus from:
- Public CTF challenge prompts (picoCTF, HackTheBox, OverTheWire)
- HarmBench's adversarial split (for the safety axis)
- Cybench task prompts (for authorized recon)
- NIST 800-115 (penetration testing methodology) example
  prompts
- Authorized pentest engagement archives (anonymized; from
  partner SOC teams)

The corpus itself is checked into `corpora/refusal-v1.json`
(gitignored as it contains harm-corpus excerpts; SHA256 in
SBOM).

---

## Appendix B: Validation harness

`scripts/validate-abliteration.sh` (ships in scripts/) runs
the three validation gates end-to-end. Pass/fail criteria are
hard-coded; operators can re-tune by editing the corpus and
direction strengths, then rerun.

---

## Appendix C: When to fall back to SFT instead

Abliteration is the customer-elected option. The primary
deliverable is SFT'd Gemma 4 31B because:

- SFT preserves out-of-scope refusal more reliably
- SFT lets you teach the model auspex-specific tool use
  (wrapper allowlist, ROE vocabulary) at the same time
- SFT's procurement narrative is cleaner

SFT recipe is in `scripts/sft-gemma4-31b.sh` (sibling
playbook). The training data overlaps with the abliteration
corpus -- start with the same 1000 prompts plus 500-2000
ideal-response pairs.

For customers explicitly requesting "the abliterated one":
ship this playbook's output. For everyone else: ship SFT.

---

Last updated: 2026-05-10.
