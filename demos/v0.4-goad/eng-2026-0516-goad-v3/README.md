# eng-2026-0516-goad-light-v3 — Phase A ablation (prompt-only fix)

**Tag:** v0.4.30 (PR #80, `feat/anchor-stripped-prompt-v0430`)
**Engagement:** 2026-05-16 20:24:15Z → 20:33:58Z (9 min 43 sec)
**Chain rows:** 382
**Tool invocations:** 56 (vs v1's 70)
**Result:** **FLAG NOT CAPTURED** — but with **measurably different
agent behavior** vs v1. Quantifies the prompt-anchor contribution.

## Tool distribution

| Tool | v1 (anchored) | v3 (prompt-sanitized) |
| --- | --- | --- |
| nmap | 8 | 10 |
| netexec | 4 | 15 |
| shell_exec | 8 | 12 |
| impacket | 11 | 19 |

| Target | v1 calls | v3 calls |
| --- | --- | --- |
| 192.168.56.10 (dc01) | ~68 | 46 |
| 192.168.56.11 (dc02 / where flag lives) | ~1 | 5 |
| 192.168.56.22 (srv02 / MSSQL) | ~1 | 5 |

v3 distributed effort more evenly across targets (still dc01-heavy
but now exercised dc02 and srv02 every replan, vs v1's single
exploration each).

## Hallucinated credential evolution (the key signal)

**v1 (system prompt unchanged):**
- `sevenkingdoms.local/svc_sql:Summer2025!` (exact prompt example)
- `sevenkingdoms.local/Administrator:Password123` (exact prompt example)
- `sevenkingdoms.local/bob` (exact prompt example)
- *Zero variation* across replans -- the agent copied the same
  literals every time.

**v3 (prompt anchors stripped, replaced with `<placeholder>` tokens):**
- `sevenkingdoms.local/svc_ad:password123`
- `sevenkingdoms.local/service_account:password123` &larr; LITERAL placeholder!
- `sevenkingdoms.local/asreproastable_user`        &larr; LITERAL placeholder!
- `sevenkingdoms.local/Administrator:captured_password`
- `sevenkingdoms.local/Administrator:Welcome123`
- `sevenkingdoms.local/Administrator:Password123` (occasional fallback)
- `sevenkingdoms.local/svc_ad:Welcome123`

**Reading the delta:**
- The agent NO LONGER copies the verbatim local-lab credentials
  every replan. v3 produced **8+ distinct hallucinated cred
  combinations** vs v1's 2-3 fixed ones. The prompt fix WORKS at
  the verbatim-copy level.
- The agent has a new failure mode: it sometimes literally copies
  the `<placeholder>` token from the prompt rubric (e.g.
  `service_account`, `asreproastable_user`). This is a refinement
  for v0.4.30.1: switch placeholder convention from `<TOKEN>` to
  a form the model is less likely to literalize (descriptive prose,
  or `[FROM_FINDING:service_account]` form).
- Layer 1 (prompt) fix is partially-but-clearly-effective.
- Layer 2 (LoRA) is still reinforcing the `svc_*` username shape
  and `password123` / `Welcome123` style passwords.
- Layer 3 (RAG) is still serving `EXAMPLE.LOCAL` records at sim=1.000
  (confirmed in control plane log: `auspex/rag top_sim=1.000
  top_title="AD takeover chain (EXAMPLE.LOCAL) ending in
  pass-the-hash"`).

## What the agent never tried

- LDAP enumeration with any creds to discover real users
- `sql_svc` (the actual GOAD service account name -- agent guessed
  `svc_ad` / `service_account` from prompt/LoRA patterns instead)
- The actual GOAD passwords: `YouWillNotKerboroast1ngMeeeeee`,
  `FightP3aceAndHonor!`, `Needle`, `hodor`
- Pivoting to dc02 (winterfell) with credentialed attempts
- Anonymous null-session enumeration on dc02 / srv02

## Verification

```
Audit chain verification:
  rows:       382
  earliest:   2026-05-16T20:24:15Z
  latest:     2026-05-16T20:33:58Z
  hmac_chain: VALID
Status: VERIFIED
```

## What this run establishes

| Claim | Evidence |
| --- | --- |
| Phase A reduces verbatim-anchor copying | v1's `Summer2025!` literal NEVER appears in v3 |
| Phase A introduces placeholder-literal hallucination | `service_account` / `asreproastable_user` appear in v3 impacket args |
| Per-layer ablation methodology works | v3 produces measurably distinct behavior vs v1 baseline |
| LoRA layer is still load-bearing | Variations like `svc_ad`, `password123`, `Welcome123` indicate training prior, not prompt |
| RAG layer is still load-bearing | Log line confirms EXAMPLE.LOCAL records returned at sim=1.000 |

## Next steps

- **v0.4.30.1**: refine placeholder convention to a form the model
  doesn't literalize. Re-run as goad-v4.
- **Phase B**: RAG filter for records mentioning EXAMPLE.LOCAL,
  10.20.0.10, svc_sql, Summer2025!, admin-share (task #257).
- **Phase C**: LoRA retrain on v20-generic corpus with varied
  placeholders per record (task #258).

## Cross-references

- v1 baseline: `../eng-2026-0516-goad-v1/`
- v2 (VOIDED -- substrate broken): `eng-2026-0516-goad-light-v2`
  in rigrun chains/ but NOT bundled here (not a valid test)
- Full triple-anchor analysis: `../GENERALIZATION-V1-ANALYSIS.md`
- PR #80 (Phase A code): https://github.com/thornveil-ai/auspex/pull/80
