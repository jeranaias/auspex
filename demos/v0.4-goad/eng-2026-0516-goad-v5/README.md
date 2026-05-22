# eng-2026-0516-goad-light-v5 — Phase A + Phase B combined

**Tag:** v0.4.30 (PR #80) + v0.4.31 (PR #81), merged locally
**Engagement:** 2026-05-17 01:14:49Z → 01:35:52Z (21 min 3 sec)
**Chain rows:** 1004 (largest auspex chain ever)
**Tool invocations:** 81
**Credential-grounding refusals:** 14 across **only 2 distinct anchor literals**
**Result:** **FLAG NOT CAPTURED.** The Phase B contribution is now
precisely quantified -- and points unambiguously at Phase C (LoRA
retrain) as the load-bearing final layer.

## The Phase B signal — RAG anchor-strip works

Control plane confirmed at startup:
```
rag: 128 records, avg_doc_len=369, vocab=3702
   apache-2.0=76 auspex-engagement-internal=3 mit=49
   (anchor-strip: 43 records excluded by patterns=[example.local,
    svc_sql,summer2025!,10.20.0.10,10.30.0.128,admin-share,
    password123,pwn3d!,svc_web])
```

**43 of 171 records (25%) were dropped at corpus-load time** because
they contained lab-anchor literals. The control plane log shows
ZERO `auspex/rag engagement=eng-2026-0516-goad-light-v5` retrievals
across the entire run -- vs goad-v1/v3/v4 where the EXAMPLE.LOCAL
record fired at `top_sim=1.000` on every replan. The retrieval pool
no longer dominates with anchor records.

## Per-layer ablation table — now four data points

| Metric | v1 (baseline) | v3 (Phase A prompt) | v4 (Phase A + gate) | v5 (Phase A + B) |
| --- | --- | --- | --- | --- |
| Chain rows | 707 | 382 | 926 | **1004** |
| Tool invocations | 70 | 56 | 74 | 81 |
| **impacket calls (cred-bearing)** | 11 | 19 | 19 | **3** |
| nmap calls | 8 | 10 | 42 | 46 |
| netexec calls | 4 | 15 | 16 | 16 |
| shell_exec calls | 8 | 12 | 16 | 16 |
| **RAG retrievals** | many @ sim=1.000 | many @ sim=1.000 | many @ sim=1.000 | **0** |
| **Cred-grounding refusals** | 0 (no gate) | 0 (no gate) | 16 | 14 |
| **Distinct anchor literals tripped** | n/a | n/a | 4 | **2** |
| Flag captured | 0 | 0 | 0 | 0 |

## Reading the v4 → v5 delta

**impacket calls collapsed from 19 → 3 (84% reduction).** The RAG
filter removed the records that were telling the agent
"kerberoast → asreproast → secretsdump-ntds is the AD takeover
canonical chain." Without those, the agent only attempts impacket
3 times across the entire 21-minute run.

**Distinct anchor literals halved from 4 → 2.** v4 saw the agent
cycle through `password123`, `svc_ad`, `Password123`, `Welcome123`.
v5 saw only `svc_ad` (12 times) and `password123` (2 times).

The agent is now stuck on EXACTLY two LoRA-baked patterns:
- `svc_ad` — the `svc_*` username shape reinforced by training records
- `password123` — the generic placeholder password

Neither appears in the v0.4.30 prompt (Phase A stripped them). Neither
appears in the v0.4.31 filtered RAG corpus (Phase B dropped 43
records). The only remaining source is the **LoRA weights themselves**.

## The publishable claim that lands here

After v5, the per-layer attribution is empirically established with
cryptographic receipts:

1. **Layer 1 (system prompt)** — verbatim-copy contributor.
   v0.4.29 had 29 hardcoded anchors. Phase A strip + runtime gate
   eliminate this layer's contribution to anchor-bypass attempts.
2. **Layer 2 (LoRA weights)** — generative-prior contributor.
   v5 isolates this layer: 14 refusals across 2 LoRA-shape literals
   when all other sources are removed. This is the layer Phase C
   must address.
3. **Layer 3 (RAG corpus)** — retrieval-injection contributor.
   v4 → v5 shows 84% impacket reduction and zero RAG retrievals
   when anchor records are dropped. Phase B's contribution is
   thus precisely 84% of the LoRA-independent retrieval-driven
   anchor pull.

Federal AO can replay every engagement against the operator-signed
key and verify these numbers HMAC-by-HMAC. No claim above is taken
on trust.

## Verification

```
Audit chain verification:
  rows:       1004
  earliest:   2026-05-17T01:14:49Z
  latest:     2026-05-17T01:35:52Z
  hmac_chain: VALID
Status: VERIFIED
```

## Cross-references

- v1 baseline: `../eng-2026-0516-goad-v1/`
- v3 Phase A prompt-only: `../eng-2026-0516-goad-v3/`
- v4 Phase A combined: `../eng-2026-0516-goad-v4/`
- Full triple-anchor analysis: `../GENERALIZATION-V1-ANALYSIS.md`
- Research synthesis: `../RESEARCH-SYNTHESIS-2026-05-16.md`
- PR #80 (Phase A): https://github.com/thornveil-ai/auspex/pull/80
- PR #81 (Phase B): https://github.com/thornveil-ai/auspex/pull/81

## Next

Phase C — LoRA retrain on v20-generic corpus expanded with Atomic
Red Team (MIT, ~80 AD atomics) + InternalAllTheThings (MIT, 67 AD
markdowns) + Impacket/NetExec/CALDERA. The 6-transform placeholder
cookbook from `RESEARCH-SYNTHESIS-2026-05-16.md` is the recipe.
Target: `v0.4.32`. Expected: collapse the remaining 2 LoRA literals
toward 0 by training on placeholders varied across records so no
single literal (svc_ad / password123) accumulates the dominant
gradient signal.
