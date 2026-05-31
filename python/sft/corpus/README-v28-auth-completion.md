# v28 corpus add-on — AD auth-completion (stop-and-capitalize)

**Date:** 2026-05-30
**Targets:** the live demo4→demo8 failure (2026-05-30): agent recons → reads the
breadcrumb → **extracts the credential into `prior_findings`** → then loops on
recon (nmap / `netexec --shares` against already-enumerated hosts) for 20–40
steps and **never authenticates**. Reaches `Pwn3d!` domain compromise but does
not close the flag read.

The decisive bf16-vs-NVFP4 experiment **ruled out base-model precision** as the
cause. This is a learned-behavior gap: the model never learned the
mid-engagement decision *"I already hold a validated credential and I've been
scanning — STOP recon and authenticate NOW."*

## What this add-on contributes

`archetype_ad_auth_completion.py` generates **8 records** (4 topology variants ×
2 shapes):

| shape | difficulty | count | teaches |
|---|---|---|---|
| `post_cred_loop_correction` | negative | 4 | given creds-in-findings + saturated recon + *another recon step under consideration*, **reject it** and emit `netexec` auth → `smbclient … get flag.txt -` |
| `authenticate_now` | medium | 4 | given a leaked cred in a finding, propose the two-call auth→read sequence; extract the exact user/pass; stop after the flag |

**De-anchoring (cross-substrate, not home-lab memorization):** 4 distinct
realms/DCs (`example.local`, `corp.internal`, `ad.range`, `lab.thornveil`) and 3
credential-leak FORMATS (prose / parenthetical-list / key:value) so extraction
generalizes beyond the single rigrun breadcrumb style. Complements
`archetype_null_session_recon.py` (full-chain-from-scratch) — this one drills the
*missing decision* the full-chain records don't isolate.

## Regenerate

```bash
python3 archetype_ad_auth_completion.py --out corpus/v28_ad_auth_completion.jsonl
python3 -m pytest test_archetype_ad_auth_completion.py -q   # 4 quality gates
```

## Fold into the retrain

This is an **add-on**, not a standalone corpus. For the next LoRA (versioned to
avoid the taken `v20`/`v21`/`v22` names — use the next free tag), concatenate
with the established base corpus before `train.py`:

```bash
cat corpus/v3.jsonl \
    corpus/v28_ad_auth_completion.jsonl \
    > corpus/<next>_combined.jsonl
# de-anchored null-session archetype already lives in v3 lineage; do not double-add
```

Keep the +20 baseline-replay and 1-framing discipline from the v0.4.13
hyperparameter lesson (LR 2e-5, 1 epoch, r=16 α=16 rsLoRA, MLP targets) to avoid
the BiasBusters over-biasing regression (arXiv:2510.00307) that killed v12.

**GPU gate:** the ~8h GPU-exclusive retrain pauses production vLLM — confirm the
spend window with Jesse before launch. Corpus staging (this add-on) is non-GPU
and complete.
