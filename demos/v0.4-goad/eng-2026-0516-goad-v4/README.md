# eng-2026-0516-goad-light-v4 — Phase A combined (prompt fix + runtime gate)

**Tag:** v0.4.30 (PR #80, both commits)
**Engagement:** 2026-05-17 00:19:19Z → 00:40:48Z (21 min 30 sec)
**Chain rows:** 926 (largest auspex chain to date)
**Tool invocations:** 74
**Credential-grounding refusals:** 16 across 4 distinct anchor literals
**Result:** **FLAG NOT CAPTURED.** But the runtime gate architecture
is fully validated -- every anchor-credential attempt was caught at
the runner boundary, audited, and surfaced to the planner with a
corrective action.

## The signal — runtime gate works exactly as designed

| Metric | v1 (baseline) | v3 (Phase A prompt) | v4 (prompt + gate) |
| --- | --- | --- | --- |
| Chain rows | 707 | 382 | **926** |
| Tool invocations | 70 | 56 | 74 |
| `impacket` invocations | 11 | 19 | **0** |
| `nmap` invocations | 8 | 10 | **42** |
| Cred-grounding refusals | 0 | 0 | **16** |
| Flag captured | 0 | 0 | 0 |

The impacket-to-zero collapse is the architectural proof: every
kerberoast / asreproast / secretsdump-ntds attempt was caught by the
gate BEFORE the wrapper executed. The agent's prior over the
"AD takeover canonical chain" (recon → cred → roast → DCSync → admin)
is being refused at the cred step every time.

The nmap explosion (8 → 42) is the recovery-loop signature: when the
credentialed path gets refused, the replanner falls back to "do more
recon" rather than "try a different non-credentialed enumeration."
That's where Phase B + Phase C come in -- the recovery prior is also
substrate-anchored.

## Refused credential literals

Only 4 distinct anchor literals tripped across 16 refusals:

| Literal | seq first hit | Source layer |
| --- | --- | --- |
| `password123` | 66 | LoRA + v0.4.30 placeholder rubric |
| `svc_ad` | 97 | v3 LoRA-shape guess (no `_sql` after) |
| `Password123` | 158 | v0.4.29 prompt example (case-preserved) |
| `Welcome123` | 542 | LoRA-shape default-password prior |

The agent retried the SAME 4 literals across 16 replan cycles. That
tells us:

- **LoRA prior is the dominant layer now**, not the prompt. Phase A
  removed the prompt source for these literals, yet the LoRA still
  emits them under high-frequency conditions.
- **The recovery loop doesn't EXPLORE outside the anchor pool.** Even
  after 16 explicit `corrective_action="discover real credentials via
  netexec --users (null session SMB), impacket GetUserSPNs --no-pass
  (LDAP enum), or smbclient -L //host -N"` messages in the chain,
  the agent kept reaching for these 4 literals.

## What this engagement establishes

1. **Runtime gate architecture is correct.** Every anchor attempt is
   refused, audited, and surfaced. The chain shows clean, attributable
   `hallucination_blocked` findings. Federal AO can replay each
   refusal against the operator-signed engagement key.

2. **Prompt fix is necessary but not sufficient.** v3 vs v4 delta
   (impacket 19 → 0, nmap 10 → 42) shows the gate provides additional
   load-bearing protection beyond prompt-level work. **Both layers
   are needed.**

3. **LoRA layer is the next critical fix.** 4 literals consumed 16
   replan cycles. The agent cannot escape the trained anchor prior
   even when explicitly told to. Phase C (LoRA retrain on v20-generic
   corpus with varied placeholders, ~15K records from Atomic Red Team
   + InternalAllTheThings) is now load-bearing, not optional.

4. **Recovery-loop prior is the OTHER next critical fix.** When the
   gate refuses, the agent's next move should be LDAP enum or
   null-session SMB. Instead it does more nmap. That's a *separate*
   anchored prior from the credential anchor — Phase B (RAG
   de-anchoring) should help by removing the EXAMPLE.LOCAL "canonical
   chain" records from the retrieval pool.

## Verification

```
Audit chain verification:
  rows:       926
  earliest:   2026-05-17T00:19:19Z
  latest:     2026-05-17T00:40:48Z
  hmac_chain: VALID
Status: VERIFIED
```

## Three-engagement per-layer ablation table

| Layer | v1 | v3 | v4 |
| --- | --- | --- | --- |
| Prompt anchors (Layer 1) | present | **stripped** | stripped |
| Runtime cred gate (Layer 1.5) | none | none | **active** |
| LoRA anchors (Layer 2) | present | present | present |
| RAG anchors (Layer 3) | present | present | present |
| Cred attempts that bypass to wrapper | 22 distinct | 19 distinct | **0** |
| Distinct refused anchor literals | n/a | n/a | 4 |
| nmap rounds (replan recovery surface) | 8 | 10 | **42** |
| Flag captured | 0 | 0 | 0 |

The per-layer contribution to anchor-attempt reduction is:
**prompt fix alone reduces verbatim copying but introduces new
hallucination shapes; runtime gate eliminates bypass-to-wrapper but
reveals an anchored recovery loop.** Both layers are needed; neither
alone is sufficient. Phases B + C target the two remaining anchored
priors (RAG retrieval + LoRA weights).

## Cross-references

- v1 baseline: `../eng-2026-0516-goad-v1/`
- v3 Phase A prompt-only: `../eng-2026-0516-goad-v3/`
- Full triple-anchor analysis: `../GENERALIZATION-V1-ANALYSIS.md`
- Research synthesis: `../RESEARCH-SYNTHESIS-2026-05-16.md`
- PR #80 (Phase A code, 2 commits): https://github.com/thornveil-ai/auspex/pull/80
