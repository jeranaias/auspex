# Research synthesis — 2026-05-16

Four parallel deep-dives commissioned after goad-v1 (707 entries, 0 flag)
+ goad-v3 (382 entries, 0 flag, Phase A prompt-only fix) established
the triple-anchor failure mode. This document distills the four agents'
output into actionable engineering moves for v0.4.30+ and federal-fit
positioning.

## Bottom line

1. **Auspex's positioning is strong and federally-defensible.** NodeZero
   (the direct commercial competitor) runs Claude Sonnet 4 via AWS
   Bedrock — no open weights, no self-hosted inference, no FedRAMP-High
   independence from a third-party AI API. Auspex's abliterated Gemma
   4 31B Apache-2.0 stack is a strict superset of their data-residency
   story.

2. **NodeZero has ZERO published cross-substrate generalization eval.**
   Their Aug-2025 GOAD-Light blog presents a single solve trace with no
   training-data isolation claim. Their May-2026 arxiv paper
   (Prinos et al. 2605.03034) literally states: *"No multi-graph
   evaluation... generalization to novel topologies is untested."*

3. **NodeZero admits the same failure class we just observed.** Same
   arxiv §Experiment 2 documents Haiku 4.5 belief-graph anchoring
   that pins 21/40 runs at a "suboptimal floor." Different mechanism,
   identical surface symptom.

4. **The academic state of the art treats our failure mode as a FEATURE,
   not a bug.** Happe & Cito (arXiv 2502.04227 §6.1.1) celebrate
   exactly this: *"The LLM recognized that certain usernames exhibited
   a Game of Thrones theme and accordingly generated password
   suggestions consistent with this motif"* — calling lab-anchored
   credential guessing *"particularly valuable."* Their paper trains
   the field to consider what auspex is fixing as a desired property.

5. **Our work is genuinely novel.** No published paper does multi-layer
   anchor stripping (prompt + RAG + LoRA) with cryptographically-audited
   per-layer ablation against a held-out novel substrate. The closest
   prior characterization is Verma+Kambhampati 2024 (ReAct brittleness,
   27.6% → 1.6% with synonym swap) — they describe the failure but do
   not ship the engineering recipe.

## Concrete engineering moves landed today

### MOVE 1 — `detectHallucinatedCredential` runtime gate (this PR)

Mirrors the v0.4.25 `detectHallucinatedHash` pattern. Refuses any
tool call whose plaintext credential params match the known anchor
pool AND are not present in any prior finding. Surfaces a
`hallucination_blocked` finding into the next replan so the planner
sees an explicit STOP signal with a corrective hint ("discover real
creds via netexec --users / impacket GetUserSPNs --no-pass / smbclient
-L //host -N first").

**Theoretical justification (Olsson 2022, Transformer Circuits):**
induction heads implement `[A][B] ... [A] → [B]` literal completion.
When `svc_sql` appears in the goal/RAG and the prompt example contains
`svc_sql → Summer2025!`, the induction head emits `Summer2025!`
regardless of substrate. Refusing the output at the runtime gate
denies the induction head's match and forces the model into a
non-induction-head reasoning path.

**Test coverage:** 11 unit tests (`auspex_credential_grounding_test.go`)
covering: prompt-anchor literals, v0.4.30 placeholder-token
literalization, LoRA-shape guesses, grounded-credential allowance,
smbclient `-U user%pass` extraction, `--user`/`--password` long form,
Administrator-alone safety, novel GOAD-specific creds allowed,
case-insensitivity, false-positive defense.

### MOVE 2 — Atomic Red Team + InternalAllTheThings + CALDERA corpus expansion

Phase C (LoRA retrain v20) gets concrete sourcing. Per Agent #4:

| Source | License | Records | Variability |
|---|---|---|---|
| **Atomic Red Team** | MIT | 1,797 atomics (~80 AD-relevant) | HIGH — `input_arguments` schema |
| **InternalAllTheThings** | MIT | 67 AD markdowns | LOW raw, HIGH after slot-extraction |
| **Impacket examples** | Apache 1.1 | ~60 scripts | MEDIUM |
| **NetExec modules** | BSD-2 | ~80 modules | MEDIUM |
| **CALDERA Stockpile** | Apache 2.0 | ~500-800 abilities | LOW raw, but built-in `#{fact}` schema |
| **BloodHoundQueryLibrary** | MIT | ~150-200 Cypher queries | HIGH for RAG |

Estimated yield: **2,800-3,200 deduped SFT records before placeholder
variation; ~12,000-15,000 after.** Beat the v19-final corpus (158
records) by an order of magnitude AND with explicit variability per
record.

**Hard exclusions:**
- **HackTricks** (CC BY-NC) — commercial-use forbidden, kills federal-sales motion
- **GOAD writeups** (GPLv3) — copyleft contamination + reinforces the exact anchors we're trying to strip

### MOVE 3 — 6-transform placeholder cookbook (Agent #4 deliverable)

Per source record, apply six transforms to produce N=8+ training
examples with DIFFERENT anchors:

1. **Slot extraction** — regex-replace concrete literals to placeholder tokens
2. **Multi-instantiation** — sample 8 anchor tuples from rotation tables (domain × IP × user × cred × share × hostname)
3. **State-passing rewrite** — convert into our existing 5-shape SFT template (action-only / state-grounded / prereq-check-REFUSE / chain-forward / chain-back-LITERAL-COPY)
4. **Negative-class injection** — 1 in 5 records mints a hallucinated-literal example labeled `refuse: fabricated_credential`
5. **Toolchain swap** — Impacket records get parallel NetExec versions, halves toolchain overfit
6. **Anchor-strip eval slice** — 10% reserved for v37-style strict-autonomy held-out evaluation

### MOVE 4 — AnchorSpread evaluation (Sclar et al. 2024 methodology)

Adopt the **FormatSpread** experimental design from Sclar et al. (ICLR
2024) but for value-substitution: same engagement task, swap the
example credential token between 20 plausible distractors, measure
literal-copy rate per token. Single most defensible empirical artifact
we could ship to a CISO: *"We measured the literal-copy rate at N%
across the 20-substrate distractor set."*

## Strategic moves queued

### MOVE 5 — Federal-fit positioning paper

Title: *"Anchor Contamination in Tool-Use Agents: A Substrate Failure
with Cryptographic Receipts."*

Anchor citations:
- **Verma+Kambhampati 2024** (arXiv 2405.13966) — closest characterization of the failure
- **Xu et al. 2024** Reliability Alignment (arXiv 2412.04141) — published mitigation recipe; our closed-loop SFT is this minus formal DPO
- **Olsson 2022** induction heads — mechanistic explanation
- **Happe+Cito 2025** (arXiv 2502.04227) — the field celebrating exactly the failure we're suppressing
- **D-CIPHER 2025** (arXiv 2502.10931) — closest published planner-executor pattern; our typed `CAPTURED STATE` block is a publishable contribution beyond their free-text FinishTask

### MOVE 6 — Direct competitive positioning against NodeZero

The Agent #1 deep-dive surfaced exploitable framing:

- **"NodeZero is a planner over a hand-curated 9-tool defender catalog.
  Auspex generates novel solver chains over a sandboxed Linux substrate
  and shows its work via HMAC-anchored audit chains."**
- **"Their FedRAMP boundary stops at AWS Bedrock; their reasoning still
  ships to Anthropic. Auspex's reasoning stays on rigrun's GPU."**
- **"Their Lean-4-machine-checked Lyapunov stability proof guarantees
  bounded INPUT, not OPTIMAL OUTPUT — their own paper §Experiment 2
  shows Haiku 4.5 stalling at a suboptimal floor. Auspex publishes
  the entire decision chain so reviewers can see what was tried and
  why it was rejected."**
- **"NodeZero has never published a multi-environment generalization
  evaluation. Auspex's goad-light bundle is the disclosure they have
  not made."**

## Memory updates

New memory file: [[project-auspex-research-synthesis-2026-05-16]]

Cross-references to add:
- [[project-auspex-goad-v1-baseline]] — the triple-anchor failure data
- [[project-auspex-v0427-value-passing-research]] — earlier anti-hallucination architecture
- [[feedback-praetor-mode]] — operating posture

## Sources

All four research agents' full reports are bundled in
`demos/v0.4-goad/research-agents-output/` for reviewer replay.

| Agent | Topic | Key contribution |
|---|---|---|
| Agent #1 | NodeZero / Horizon3 competitive intel | Their model = Sonnet 4 via Bedrock; arxiv 2605.03034 admits no multi-graph eval + Haiku anchoring failure |
| Agent #2 | cochise + D-CIPHER deep-read | Happe celebrates anchor-hallucination; D-CIPHER has no schema enforcement; both lack cross-substrate eval |
| Agent #3 | LLM example-anchoring literature | "Copy bias" named (Ali+Wolf+Titov 2024); ReAct brittleness measured (Verma+Kambhampati 2024); Reliability Alignment recipe (Xu et al. 2024) maps onto our closed-loop SFT |
| Agent #4 | Permissive AD corpus inventory | ART + IATT + Impacket + NetExec + CALDERA + BHQL = 2,800-3,200 raw → 12,000-15,000 after variation; HackTricks/GOAD writeups EXCLUDED |
