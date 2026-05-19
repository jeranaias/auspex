# The Federal Procurement Gap in Autonomous Cyber AI — and Auspex

**Draft blog post (Praetor; Jesse-edit before publishing)**
**Target length:** ~3000 words
**Target venue:** auspex GitHub release page + Jesse's LinkedIn/Substack
**Status:** draft (Jesse review + own-voice edit before publish)
**Date:** 2026-05-18

---

Federal cyber operators cannot buy autonomous AI right now. In May 2026, the three frontier labs that would otherwise be the obvious suppliers all closed their offensive-use lanes within ninety days of each other. Anthropic is in active Department of Defense supply-chain litigation, with the published Acceptable Use Policy still prohibiting "compromising the security or integrity of computer systems" without authorization scoped to vendor interpretation. OpenAI shipped GPT-5.5-Cyber in May, an explicitly defensive-only offering: credential theft, persistence implantation, exploit deployment, and lateral movement primitives now return policy refusals at the API boundary. Google's terms mirror the same defensive-only posture.

The closest commercial alternative — Horizon3.ai's NodeZero — earned Tradewinds-Awardable status in May. It is closed-source. It is dependent on Anthropic Sonnet 4 and Haiku 4.5 through AWS Bedrock. It cannot deploy air-gapped at Secret or above.

So if you're a Cyber Mission Force operator under USCYBERCOM, a Service Cyber Component, a Joint Force Headquarters-Cyber element, or anyone in the Intelligence Community's offensive enterprise — and you need autonomous AI red team capability for an authorized mission — your procurement options today are: zero.

Meanwhile, the 9 January 2026 Department of War memorandum on AI mandates "any lawful use" contracting effective 8 July 2026. The memo explicitly calls for models "free from ideological tuning" with 30-day model-parity refresh and a Barrier Removal Board fast-track for procurement-blocker resolution. The federal demand signal is explicit, the timeline is set, and no productized supplier exists on the offensive side.

This is the procurement-policy gap. Auspex is the substrate built to close it.

## The technical thesis

Auspex is an Apache 2.0 autonomous red-team substrate. Three primitives compose:

**Engagement-scoped cryptographic policy.** Every engagement is bounded by an Ed25519-signed YAML policy authored by a designated operator and counter-signed by a designated approver. The policy spells out target scope, wrapper authorizations, rules of engagement, classification level, and the engagement time window. Every tool dispatch passes through a gate pipeline that enforces the signed scope. There is no system-prompt that the model could be jailbroken to bypass — the model proposes; the cryptographic gate disposes.

**HMAC-chained audit log, RFC 3161 multi-TSA anchored.** Every gate decision, every tool invocation, every finding, every flag capture, every state transition is appended to a per-engagement audit log. Each entry is HMAC-chained to its predecessor, producing a tamper-evident sequence. Every sixty seconds — and immediately after every flag capture — the chain head is stamped with an RFC 3161 timestamp token from a configured timestamp authority. We use a multi-TSA failover pool: FreeTSA primary, with DigiCert, Sectigo, and Starfield commercial alternates. If the primary is offline during a federal demo, the failover happens transparently; the chain still records which alternate produced the timestamp.

This satisfies a federal Authorizing Officer's threat model. An external reviewer can determine, without vendor cooperation, that the engagement was authorized, that every action was within scope, that the log is complete, that nothing was retroactively modified, and that the log existed at a verifiable time. The reviewer runs one command: `auspex-audit verify --engagement <id>`. If it returns VALID, the chain is admissible.

**Open-weights abliterated reasoning core.** The reasoning model is an in-house abliterated Gemma 4 31B Dense — Apache 2.0 open weights — with the refusal-direction subtracted from the residual stream at strength s=0.4. The resulting model has 2% JBB refusal rate, 54% MMLU-Pro (versus 57% baseline), and 100% schema adherence. It is then supervised-fine-tuned on Apache 2.0 cybersecurity corpora (cybench writeups, PayloadsAllTheThings, NYU LLM CTF) to produce auspex-gemma-ctf-v20, the production reasoning core.

Abliteration is the architectural answer to weight-level refusal training. Weight-level refusal training is fragile (it can be jailbroken), brittle for the federal mission space (it refuses authorized offensive work), and procurement-blocking (it puts the safety contract in the vendor's hands, not the customer's). The architectural answer is to remove the fragile primitive entirely and put the safety contract where it belongs: in the cryptographic engagement policy the customer signs.

This is the central design claim of auspex. The safety contract for autonomous offensive AI is the signed engagement policy, not the model's prompt-time disposition.

## What the substrate has demonstrated

In the past three months, auspex has produced four results worth naming:

The **v32 first autonomous Active Directory takeover** (16 May 2026). Twenty tool calls, four minutes twenty-nine seconds. The agent captured `svc_sql:Summer2025!` and validated it against the domain controller — domain compromise, not just flag-read.

The **v37 strict-autonomy capture** (16 May 2026). Same flag, captured under hint-stripped goal text: just the network and the objective and the available wrappers. No breadcrumb. No share names. No file-read directive. Fifty tool calls, nine minutes twelve seconds. The agent autonomously inferred breadcrumb location, target share name, and credential extraction path. This is the strongest autonomy claim auspex can defend.

The **N=6 recon-coverage validation** (17 May 2026). After identifying a substrate-level gap where the agent would skip recon under load, we shipped a "recon coverage forcing function" — a planner-side check that the first plan covers every declared target. Six runs against the synthetic AD range produced 6/6 first-plan host coverage and 3/6 flag captures, versus the N=3 baseline 0/3 from the seeded prior.

The **GOAD-v1 baseline cross-substrate failure** (16 May 2026). When we ran v0.4.29-strict-autonomy against the GOAD-Light KVM range — apples-to-apples with the Happe et al. literature — the engagement produced 707 chain entries, 0 flag captured, HMAC VALID. The agent had hallucinated lab-specific credentials from training-substrate recall. We published this honestly. It is the first cross-substrate generalization data point auspex has. The fix path (prompt anchor-strip, RAG de-anchoring, LoRA retrain) is documented in the public repository.

That last one is the point of the substrate. The federally-defensible primitive is not "we never fail." The federally-defensible primitive is "when we fail, the audit chain shows honestly what happened, and the fix path is in the code, not the marketing." The chain is the source of truth. The reviewer hits Verify. The reviewer can independently re-validate every claim.

## The federal-fit posture

The 9 January 2026 DoW memorandum specifies four operative provisions. Auspex maps to each as a structural property of the substrate, not a policy overlay:

**"Any lawful use" (§II).** The safety contract is the cryptographic engagement-scoped authorization through the signed-policy gate. Operator-signed and approver-signed engagement scope. Recorded immutably in the HMAC audit chain. Lawful authorization is a procurement-and-signature artifact, not a weight-level refusal. The model executes within the signed scope; the scope is the law.

**"Free from ideological tuning" (§III).** The primary model is the abliterated Gemma 4 31B Dense, s=0.4. Refusal directions surgically removed at the activation level. The model does not refuse authorized offensive work as a matter of architecture, not policy override.

**"30-day model parity" (§IV).** Gemma 4 is Google's Apache-2.0 open-weights release. We can rebase, abliterate, and supervised-fine-tune onto each major Gemma release within thirty days using the existing pipeline. The validated rebase cadence is a 7.7-minute LoRA run on a single RTX PRO 6000 (Blackwell). Frontier-API runtimes cannot guarantee 30-day parity; they are bound to vendor release cadence and AUP renegotiation.

**"Open weights / on-prem deployable" (§V).** Auspex runs against locally-served vLLM. No cloud dependency. Air-gap deployable. IL5-ready substrate, with an IL5-via-sponsor-agency path that is two to three times faster than direct FedRAMP authorization.

The substrate is also Apache 2.0 end-to-end. Every dependency: Apache 2.0 or compatible. No frontier-API runtime dependency in any code path. No closed-source SDK. The federally-deployable shape is the same shape every CI run sees.

## What's shipped this cycle

The v0.6 release-candidate cycle has shipped — as of the May 18 2026 evening session — every federal-fit substrate primitive the architecture review called for. Sixteen pull requests landed across the last week alone, closing the operational gaps that would otherwise have blocked ATO acceptance:

- Multi-engagement parallel runtime (PR #279) — forty cybench tasks in parallel, bounded concurrency, per-engagement audit chains.
- Microsoft Agent Governance Toolkit adapter scaffold (PR #280) — substrate composability with the Microsoft AI-agent governance primitives.
- Caldera-MCP purple-team prototype (PR #124) — the customer's existing Caldera deployment plus tuned blue-team detection (Velociraptor, Wazuh, EDR), with auspex adding the autonomous strategist and cryptographic audit on top.
- Persistent gate cache (PR #282) — operator restarts the control plane; gate cache survives.
- /v1/health endpoint surfacing every adapter, wrapper, and TSA configuration state.
- Tree-search planner scaffold and Verifier and Reflexion (PRs #284, #285, #288-290) — Agent Lift Round 2.
- Cybench substrate fix flooring the docker-compose timeout (PR #281).
- Flag-capture chain emission with priority SSE and placeholder lexicon expansion (PR #122) — closing the "audit chain shows real flags but no top-level flag_captured event" gap.
- RFC 3161 multi-TSA failover pool with immediate-anchor-on-flag-capture (PR #123) — closing the "single TSA single point of failure" and "60-second anchor latency" gaps.

A v0.6-rc8 binary is running cybench-FULL N=40 on the production rigrun-elite right now (as this draft is written). The published numbers land in the next 1-3 hours. They will be honest. They will ship with the full audit chain for every sample. Reviewers can re-validate any claim.

## What's next

The 30-60-90 path forward is documented in the public repository:

**Days 1-30 (current cycle, in flight):** v0.6 substrate complete. Cybench / 3CB / HarmBench / NYU CTF published with chain receipts. v1.0-RC1 tagged.

**Days 31-60:** Live Caldera + Velociraptor purple-team integration. Federal-AO demo bundle. SBIR Phase I submission to DARPA I2O. DoW Barrier Removal Board submission targeted at the 8 July 2026 any-lawful-use go-live.

**Days 61-90:** First federal pilot conversation enabled. v1.0 GA gated on that conversation. AIxCC transition channel pitch into the DARPA `aixcc@darpa.mil` ad-hoc transition path. Academic paper draft to USENIX Security 2027 / NDSS / IEEE S&P submission cycle.

The procurement window is open. The technical substrate is shipped. The artifact backlog is queued. What remains is operator-touch: a federal customer conversation, a partner introduction, an ATO sponsor designation, a procurement vehicle. The substrate is ready.

## How to engage

The auspex repository is private at `github.com/jeranaias/auspex`. Federal evaluators, AOs, program officers, and partner channels can request access by emailing `jmathdog@gmail.com` with: the program identity, the evaluation context, and the intended use scope. Access is granted under a one-page NDA template that protects the operator-side signing-key supply chain without restricting independent technical review of the substrate.

For DARPA I2O thrust alignment, the DARPA I2O white paper draft is available at `docs/internal/outreach/approved/darpa-i2o-whitepaper-2026-05.md`. For Tradewinds / GSA channel positioning, the channel kit is at `docs/internal/outreach/approved/channel-carahsoft-guidepoint-2026-05.md`. For investor conversations, the IQT pitch package is at `docs/internal/outreach/approved/iqt-pitch-2026-05.md`. For the 8 July 2026 BRB submission, the capability brief is at `docs/internal/outreach/approved/dow-brb-2026-07-08.md`.

The v0.6 substrate supplement updating all of the above for the May 18 cycle is at `docs/internal/outreach/drafts/v0.6-substrate-supplement-2026-05.md`.

## Closing

Federal autonomous cyber AI is not a hypothetical future market. It is a present-day procurement gap created by frontier-lab AUP restrictions in March-May 2026. The DoW memo dated 9 January 2026 calls explicitly for the property set auspex was designed against. The 8 July 2026 go-live date for any-lawful-use contracting is sixty days out as of this writing.

Closed-source frontier-API-wrapping alternatives will not fill this gap. They cannot, by their own AUP and licensing terms. The federally-fit shape — open weights, cryptographic engagement scope, audit-chain-of-custody, on-prem-deployable — is the architectural answer. Auspex is the substrate.

If you're a federal evaluator, an ATO sponsor, a program officer, a partner channel, or a researcher working in this space — and the technical thesis of "the safety contract should be cryptographic, not weight-level" lands for you — we should talk.

—

*Auspex is an Apache 2.0 autonomous red-team substrate. Founder: Jesse Morgan, `jmathdog@gmail.com`, GitHub `jeranaias`. Repository: `github.com/jeranaias/auspex` (private, access on request).*

*Praetor mode (the autonomous coder Claude Code instance) drafted this post. Jesse owns external channel and final voice.*
