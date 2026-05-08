# 14 — Competition

> Honest assessment. Each entrant is real and well-resourced. The wedge is positioning, not capability claims.

## Competitive landscape

| Competitor | Origin | Funding | Posture | Direct overlap |
|---|---|---|---|---|
| XBOW | 2023, ex-OpenAI / GitHub Security | Sequoia-led ~$75M+ | Autonomous AI bug-finding; HackerOne #1 leaderboard | High on commercial web; low on federal-fit |
| Horizon3.ai | 2019 | $100M+ | Autonomous internal pentest, mature commercial sales | Direct on internal pentest; cloud-only is the gap |
| Pentera | 2015 | $300M+ public-ish | Autonomous validation, large commercial install base | Adjacent (continuous validation); not red team in our sense |
| HackerGPT | 2023 | <$5M reported | AI security copilot, ChatGPT-style UX | Adjacent; chatbot, not platform |
| PentestGPT | NTU research, 2023 | n/a (academic) | Open-source baseline | Adjacent; no production path |
| Mandiant Advantage / similar incumbents | Google, others | Massive | Threat intel + CTI + advisory | Adjacent; not autonomous tooling |
| MITRE Caldera | MITRE, 2017 | Federally funded | ATT&CK-aligned adversary emulation, blue/purple | Complementary; not direct competition |
| BishopFox CAST / similar consulting platforms | Various | Various | Service-firm internal platforms | Indirect; we wrap, they consult |
| Sliver / Mythic / Havoc | Various OSS | n/a | OSS C2 frameworks | Complementary (we wrap them) |

## XBOW teardown

**What they do well.**
- Top-tier engineering team
- Genuine performance on HackerOne — leaderboard is real
- Strong narrative around "AI-native pentesting"
- Backed by name-brand VC; enough capital for long runway

**Where they're weak for our buyer.**
- Cloud-only deployment (last public stance)
- No on-prem / enclave story
- No federal compliance package
- Audit story is "logs in our cloud"
- Targets bug bounty + commercial; federal is not their go-to-market

**What we'd need to watch for.**
- Public announcement of on-prem / federal deployment
- Hiring senior offensive operators with federal background
- Acquisition by a federal-friendly buyer (Booz, Leidos, MITRE Engenuity)
- Any move toward a capability gate / scope-as-code feature

**Posture.** We don't beat them on autonomous web bug-finding. We don't try. We win the buyer who can't run them on their own data.

## Horizon3.ai NodeZero teardown

**What they do well.**
- Mature commercial product; 100s of customers
- Strong sales motion in mid-market commercial
- Continuous validation framing resonates with security ops teams
- Real autonomous internal pentest capability

**Where they're weak for our buyer.**
- Cloud-tethered (their infrastructure runs the engagement)
- Federal customers ask annually; they don't have a clean answer
- Audit posture is product-internal, not signet-equivalent
- Their model is "we run the test, deliver the findings" — not "force-multiplier for your operators"

**What we'd need to watch for.**
- "NodeZero Federal" SKU launch
- Any FedRAMP-Moderate authorization announcement
- Acquisition by a federal player

**Posture.** Direct competitor for the internal pentest use case in regulated commercial. Federal posture is our differentiator. Continuous validation differs from our wedge.

## Pentera teardown

**What they do well.**
- Autonomous validation at scale
- Mature commercial product
- Strong analyst recognition (Gartner, Forrester)
- Public-ish (filed S-1 at one point)

**Where they're weak for our buyer.**
- Validation, not red team — different shape
- Cloud-tethered
- No federal-grade audit posture
- Limited tactical / engagement-shaped use cases

**Posture.** Adjacent. We coexist; some customers will run both. Pentera does continuous validation, we do red team engagements with the same audit discipline.

## HackerGPT teardown

**What they do well.**
- Easy-to-use chatbot interface
- Lowers barrier to entry for less-experienced testers
- ChatGPT-style UX

**Where they're weak.**
- Chatbot is not a platform
- No engagement state, no scope-as-code, no audit chain
- Suitable for individuals, not teams or federal customers

**Posture.** Different category. We don't compete; they don't win our buyers.

## PentestGPT teardown

**What they do well.**
- Foundational research
- Open source — community-friendly
- Useful baseline for the field

**Where they're weak.**
- Research project, not production
- No path to ATO
- Limited operator UX
- No multi-agent coordination

**Posture.** We acknowledge as foundational research. Citation in our papers; not competition.

## MITRE Caldera teardown

**What they do.**
- ATT&CK-aligned adversary emulation
- Federally funded; widely adopted in DoD blue/purple teams
- Open source (Apache 2.0)

**Why we are not direct competitors.**
- Caldera is adversary emulation (deterministic, scripted)
- Auspex is live red team with AI agents
- Different use cases; complementary in a customer

**Integration opportunity.** We export ATT&CK Navigator-compatible heatmaps; Caldera consumes / interoperates. Joint customer story.

## Established offensive vendors (Bishop Fox / Mandiant / IOActive / etc.)

These are services firms. They don't sell a platform; they sell engagements. We compete in a sense but more often:

- They become a customer (our platform powers their engagements)
- They become a partner (joint engagements where they bring senior ops, we bring tooling)
- They become a competitor only if they decide to commercialize their internal platform

**Posture.** Treat as channel partners. Avoid framing them as competitors in our marketing — we share the mission.

## Federal incumbents

Several companies have federal-cyber GTM that overlap with adjacent capability:

- **Booz Allen / Leidos / MITRE Engenuity / Peraton.** Systems integrators with cyber practices. Channel partners for at-scale deployment.
- **Two Six Technologies (formerly Two Six Labs).** Cyber tool development for IC. Indirect overlap — we could be acquired by or partner with.
- **CACI / SAIC.** Cyber services with platform aspirations. Indirect.
- **Cyberreason / SentinelOne / CrowdStrike.** Defensive (EDR) — adjacent. Auspex output feeds into their platforms.

**Posture.** Most are partners or channel. Direct competition only if they ship an offensive platform.

## Open source ecosystem

- **Sliver / Mythic / Havoc / Caldera / BloodHound CE / Impacket / NetExec.** All OSS, all wrapped by us.
- **Anthropic Claude Code / Continue / Aider.** Generic AI-CLI tools. Not red team; not competition.

## Threat: a frontier lab launches an offensive AI tool

OpenAI, Anthropic, Google could ship offensive AI tools as features of their main products. Probability low (each has stated safety positions against this); impact would be substantial.

**Mitigation.**
- Auspex's value is governance (signet, scope-as-code, audit), not raw model capability
- Frontier labs unlikely to ship governance overlay tailored to federal procurement
- We are a federal-friendly customer of frontier APIs; relationship of consumer not competitor

## Threat: open-source ecosystem reproduces signet-equivalent

Possible. Mitigation:

- Signet itself is open source; the moat is auspex's integration depth and federal compliance package
- Our scope-as-code compiler is the unique work; harder to replicate from outside
- First-mover advantage in customer policy artifacts

## Threat: nation-state development of offensive AI tooling

Real. Adversaries are developing AI-augmented offensive capability. We are not competing in that arena directly; we're enabling the defender side via authorized red team operations. Tangential implication: mature offensive AI in the wild raises the urgency of mature defender-side tooling. Tailwind.

## Threat: regulatory shift restricting offensive AI tools

Possible regulatory categorization (similar to ITAR for cryptography in the 1990s). Mitigation:

- Active engagement with policy stakeholders (NIST AI RMF, OMB, agency CIOs)
- Auspex is structured for compliance: signet-gated, audited, closed-distribution
- Position auspex as the responsible-deployment example, not the cautionary tale

## Win-loss analysis (anticipated)

For each anticipated loss reason, the counter-narrative:

| Loss reason | Counter |
|---|---|
| "We already have XBOW for web testing" | "Run XBOW for web; auspex for the rest of the engagement. Or run only auspex with deeper scope discipline." |
| "We use Pentera for continuous validation" | "Pentera validates. Auspex emulates a red-team engagement. Different use case." |
| "We have internal red team; we don't need a tool" | "Tool augments your red team. They stay in control. Audit chain proves it." |
| "We can't deploy AI tools in our enclave" | "Auspex is mycelium-based, on-prem-first. No outbound calls in IL5 mode." |
| "We can't get ATO for AI tools" | "Auspex is built specifically for ATO. Compliance package included." |
| "We don't trust AI not to wander" | "Architecturally cannot wander. Scope is compiled. Drift is detected. Refusal is mechanical." |

## Win-win analysis (anticipated)

For wins, the decisive factors we expect:

1. Authorizing Official accepts the audit posture — first time
2. Scope-as-code makes legal and contracts comfortable
3. Mycelium / on-prem story unblocks IT
4. Operator-led framing resonates with cyber leadership (no replacement narrative)
5. Federal-grade reporting matches existing customer artifacts

## Open questions

- **Should we reference competitors by name in marketing?** Federal buyer norms — generally no. Industry-specific blog posts — selectively, factually.
- **Joint customer engagements with friendly competitors (Bishop Fox, Mandiant)?** Yes; they bring expertise, we bring tooling. Discuss case-by-case.
- **Acquisition risk.** What's our posture toward an XBOW or Horizon3 acquisition offer? Recommendation: engage; valuation depends on stage; preserve mission alignment for federal customers.
