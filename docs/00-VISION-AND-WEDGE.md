# 00 — Vision & Wedge

## The problem in one sentence

Federal and regulated-commercial buyers cannot adopt existing AI red team platforms because every one of them treats the LLM's prompt-stated compliance as load-bearing for safety, scope, and classification — and the buyers have read enough incident reports to know that's a bad bet.

## The bet in one sentence

If we separate **deciding what to attack** (the model) from **being allowed to attack it** (signet), and compile the SOW into the latter rather than negotiating it with the former, we get a product that's structurally trustworthy in environments where every existing competitor is structurally untrustworthy.

## What's load-bearing today vs what should be

| Concern | Today's AI red team tools | Auspex |
|---|---|---|
| Stay in scope | "We told the model the scope in the system prompt" | Scope compiled to signet ADMISSION checks; out-of-scope assets architecturally cannot be addressed |
| Don't exfil customer data | "We told the model not to" | ScopeDriftCheck on every output chunk; HMAC audit chain |
| Don't run destructive tools | "We have a destructive-action allowlist" | Risk-tier gate at COMMITMENT stage; T6+ requires HITL signature; T7 architecturally unreachable |
| Operate at correct classification | Hand-waved | ClassificationGateCheck + classification-aware inference router (rigrun) |
| Audit the engagement | App-level logs | Tamper-evident HMAC-chained ledger; signed receipts per action |
| Run inside the customer's enclave | "We support on-prem" (fine print: with internet for inference) | mycelium distributed inference; zero outbound for engagements at IL5+ |

The right column is not feature gloss. It is the entire product.

## The market

### Primary: federal offensive security

- DoD Cyber Mission Force teams running authorized red team operations against DoD networks
- USCYBERCOM Joint Force Headquarters–DODIN (JFHQ-DODIN) for blue/purple team operations
- Service Component Cyber Commands (ARCYBER, AFCYBER, MARFORCYBER, FLTCYBER, SPACECYBER)
- DOE labs and national labs running internal red teams on classified infrastructure
- FFRDCs (MITRE, Aerospace, Lincoln Lab, Sandia) running adversary emulation
- Intelligence Community customers with internal offensive needs

**Why we win here:** they cannot use cloud-only tools, they cannot accept "the LLM stays in scope because we told it to," and their existing pentest workflows are the most under-tooled in the entire offensive security market.

### Secondary: regulated commercial

- Defense industrial base contractors with classified network test requirements (DFARS 252.204-7012)
- Financial services with internal red teams subject to OCC/FFIEC supervision
- Critical infrastructure (energy, water, telecom) under TSA / CISA directives
- Healthcare systems with HIPAA-bounded engagement requirements

**Why we win here:** auditable agentic tools are a checkbox most other vendors can't honestly tick.

### Explicitly not the market

- Bug bounty hunters (price-sensitive, signet overhead is wrong shape)
- Solo consultants (won't pay enterprise, don't need federal compliance)
- Penetration testing firms doing standard commercial work (existing tools work for them)
- Anyone who wants "click button → get pentest" with no operator (we explicitly refuse this framing)

## The buyer journey

The buyer is a **federal offensive security team lead** or **director of detection engineering** at a regulated commercial. They have been told for 18+ months by leadership that "AI red team tools are coming." They have evaluated XBOW or NodeZero or PentestGPT and bounced for one of three reasons:

1. **No on-prem.** Cannot send customer data to vendor cloud.
2. **No audit story.** Cannot demonstrate to their AO/ATO process what the tool will and won't do.
3. **No scope discipline.** Cannot trust the tool not to wander.

Auspex is the answer to all three. The sales motion is:

1. **Outreach via existing federal Rolodex** (Thornveil's SBIR/STTR network, ARCYBER MMP work, USMC contacts).
2. **Architecture pre-read** sent before the demo. The signet/mycelium/scope-as-code story sells before the demo runs.
3. **Demo in their environment** (not ours). Walk through the SOW intake → policy compilation → engagement → audit chain.
4. **Pilot under existing ATO.** Three engagements over 90 days. Pilot fee: $250–$500K depending on scope.
5. **Conversion** to enterprise license: $1M–$3M/yr per command/team, depending on user count and engagement volume.

## Why we win against each competitor

| Competitor | They do | We do | Why we win the federal/regulated buyer |
|---|---|---|---|
| **XBOW** | Autonomous AI bug-finding, leaderboard-grade web app coverage | Same scope of capability via wrapped tooling, but with signet gates and on-prem inference | Their "we hit #1 on HackerOne" doesn't translate to internal pentest. They have no audit story for federal AOs. Cloud-only. |
| **Horizon3 NodeZero** | Autonomous internal pentest, well-funded enterprise sales | Comparable scope, plus IL5-fit and scope-as-code | They run on their cloud. Federal customers have asked for years; they don't have a clean answer. |
| **Pentera** | Autonomous validation, public-ish company, mature | Comparable scope, plus federal compliance and signet | Their model is continuous validation, not operator force-multiplier. Different shape. |
| **HackerGPT** | AI security copilot, ChatGPT-style interface | Multi-agent with signet gating and scope-as-code | They're a chatbot. Not a red team tool. |
| **PentestGPT** | NTU academic baseline, open-source | Production-grade descendant of the same insight | Research project, no path to federal ATO. |
| **MITRE Caldera** | ATT&CK-aligned adversary emulation, blue/purple | Live red team, not emulation | Different use case. We integrate with their format for purple-team value-add. |

## Defensibility — what's actually hard to copy

1. **The scope-as-code compiler.** This is six months of compiler-design work that nobody else has done. Once in customer hands, the policy artifacts are sticky.
2. **Signet integration depth.** A competitor would need to build their own capability gate or wrap signet. Wrapping signet drives them onto our substrate.
3. **The federal compliance package.** ATO documentation, NIST 800-53 mapping, FedRAMP path. Eighteen months of artifact production.
4. **Tamper-evident audit chain compatible with NIST 800-53 audit-content requirements.** Not technically novel; bureaucratically novel.
5. **The closed distribution channel.** Once we have ten federal design partners, network effects in the federal contracting world are real and durable.

What's *not* defensible: agent prompts, individual tool wrappers, UI. We assume those get copied. The product is the architecture.

## Strategic risks (full register in [13-RISK-REGISTER.md](13-RISK-REGISTER.md))

- **Co-founder risk.** Without a senior offensive operator on the founding team, the product decisions will be subtly wrong in ways that lose deals. This is the single largest risk and the gating constraint on serious resource commitment.
- **Distribution risk.** Closed-beta to authorized teams under SOW means slower revenue ramp than a self-serve SaaS. We accept this. Self-serve in this category is irresponsible.
- **EDR cat-and-mouse.** Mitigated by orchestration-not-novel-implants posture, but we still need to ship updates as wrapped tools burn.
- **Federal sales cycle.** 9–18 months. Mitigated by Thornveil's existing federal contacts shortening the cold-outreach phase.
- **Export controls.** Offensive cyber tools have ITAR/EAR exposure. See [EXPORT_CONTROLS.md](../EXPORT_CONTROLS.md).
- **Reputational risk on misuse.** Mitigated by closed distribution, signet architecture, and explicit refusal of "anyone with credit card" sales.

## What success looks like at 24 months

- 6–10 federal design partners, mix of DoD service cyber commands and FFRDC labs
- 3+ converted enterprise contracts at $1M+/yr
- ATO at IL5 with at least one customer
- Auspex referenced as the example in at least one DoD AI policy memo or NIST SP draft
- Signet adoption accelerated by being the substrate underneath auspex (network effect)
- A team of 8–12: founders, 2 senior offensive operators, 3 platform engineers, 1 ATO/compliance lead, 1 design partner success, 1 GTM

## What success does *not* look like

- A leaderboard rank
- 10,000 GitHub stars
- A self-serve SaaS sign-up flow
- A demo video that goes viral
- Anything that conflates "agent capability benchmark" with "product"

We are explicitly building the *boring* product that wins federal contracts, not the flashy one that wins Twitter.
