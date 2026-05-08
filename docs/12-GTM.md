# 12 — GTM

> Federal-first. Closed-beta. The opposite of self-serve.

## Positioning

**One-liner.** *Signet-gated AI red team for federal and regulated commercial. Capability-bounded autonomy. Engagement-bound scope. Tamper-evident audit. Designed for environments where every action must be defensible to an Authorizing Official.*

**Tagline.** *The model proposes. signet authorizes. Your engagement stays in scope.*

**Anti-positioning.** Not a self-serve SaaS. Not "AI does pentesting." Not for solo consultants. Not a Cobalt Strike replacement. Not a magic button.

## Buyers

### Primary buyer: Federal Offensive Cyber Team Lead

**Title varies.** Director Red Team / Chief, Cyber Mission Force Element / Lead, Adversary Emulation. Often O-5/O-6 active duty or GS-14/15 civilian.

**Pain.** Ordered to "evaluate AI red team tools." Everything they've evaluated has been cloud-only or has no audit story. Their AO has refused ATO for every candidate. Capability is not in dispute; governance is the blocker.

**Win.** "I can run this in my enclave with my AO's signature on day one."

### Secondary buyer: Director of Detection Engineering / Internal Red Team Lead at Regulated Commercial

**Title varies.** VP Detection Engineering / Director Red Team / Lead, Continuous Validation.

**Pain.** Internal red team is under-tooled compared to commercial pentesters. AI tools exist but legal/compliance has flagged data egress and audit gaps.

**Win.** "We can run this internally with our SOC 2 / FedRAMP commitments intact."

### Tertiary buyer: FFRDC Program Manager

**Title.** PM at MITRE / Aerospace / Lincoln Lab / Sandia / etc., running adversary emulation programs.

**Pain.** Their adversary emulation is human-intensive. Hard to scale. Their funding likes the AI angle but procurement balks at agent-driven tools without rigorous audit.

**Win.** "Replicable, auditable adversary emulation at meaningful scale."

## Sales motion

### Phase 1: Pre-launch outreach (Phase 0–1 of roadmap)

- Thornveil's existing federal Rolodex — direct outreach to known contacts
- Strategic relationships through Thornveil's SBIR/STTR program (TRAVERSE, ARCYBER MMP)
- Selective conference presence (no booths; speaking only): RSA Federal Day, Black Hat Federal, USCYBERCOM industry days
- One open-source artifact per quarter (signet plugin packs, schema specs) to build technical credibility
- Long-form writing: founder Substack, technical deep-dives. The launch piece on the AI agent-deletes-database incident is the template.

### Phase 2: Design partners (Phase 1–3)

- 6–10 design partner engagements at sub-market pricing ($150K–$300K / engagement)
- Design partner agreement: full feedback rights, co-development of customer-format report templates, joint case study (with appropriate redactions)
- Each design partner delivers two artifacts: a quarterly engagement and a public reference (logo + quote)

### Phase 3: First production contracts (Phase 3–4)

- Design partners convert to enterprise license at $1M–$2M / yr
- Per-license: unlimited engagements within scope, named operator seats, dedicated customer success engineer
- Volume discount tiers for command-level and service-component contracts

### Phase 4: Programmatic federal sales (Phase 5+)

- Set up GSA Schedule 70 or comparable contract vehicle (SEWP, ITES-SW2, CIO-CS)
- Target service-component-level contracts (ARCYBER, AFCYBER, etc.) at $3M–$8M / yr
- FFRDC partnerships for niche customer access (TS/SCI-only environments)
- International allies (UK, AUS, CAN, NZ — Five Eyes) by Phase 8

## Pricing

### Pilot (Phase 2 design partners)

- $150K–$300K per engagement-set (3 engagements, 90 days)
- Includes: deployment, operator training, dedicated support, customer-format reporting

### Enterprise license (Phase 3+)

| Tier | Price | Inclusions |
|---|---|---|
| **Team** | $400K–$800K / yr | 5 named operators, unlimited engagements, dedicated CSE |
| **Command** | $1M–$2.5M / yr | 25 named operators, unlimited engagements, on-site customer success, FedRAMP-compliant if applicable |
| **Component** | $3M–$8M / yr | Multi-team rollout, multiple enclave deployments, 24/7 support, joint roadmap influence |

### Auspex Enclave Appliance (Phase 6+)

- Hardware bundle: control plane VM, mycelium worker pool (6×RTX 6000 Pro Blackwell or 12×RTX 5090), storage, networking
- Bundled: 1-year support, software license
- Price: $300K (small), $700K (standard), $1.4M (large)
- For air-gapped customers wanting turnkey deployment

### Custom integrations / professional services

- Tool wrapper development on customer demand: $50K–$150K per wrapper
- Custom report format development: $25K–$75K per format
- ATO support engagement: $200K–$500K depending on complexity
- These are pass-through pricing; not core revenue, but unlock customer adoption

### What we don't do on price

- No per-engagement metering (operators must be free to engage without watching the clock)
- No "AI usage" surcharges (we eat the inference cost; it's bundled)
- No enterprise lock-in tactics like data hostage or non-portability features
- No "negotiate down via attrition" pricing (price is the price; volume tiers are transparent)

## Channel strategy

**Direct only in Phase 0–4.** Federal sales requires direct trust-building; channel partners introduce noise and trust gaps that hurt early.

**By Phase 5+:** consider partnering with:

- Federal systems integrators for at-scale deployments (Booz Allen, Leidos, MITRE Engenuity, Peraton)
- Specialty offensive-security firms (Bishop Fox, Mandiant, IOActive) for joint engagements where they bring domain expertise and we bring tooling
- ATO-focused firms (FedRAMP advisory) for compliance acceleration

Channel partners get attribution and bring prospects we can't reach. They do not get exclusive territory.

## Customer success

Each enterprise customer gets:

- Dedicated Customer Success Engineer (CSE) — federal-cleared as needed
- Quarterly engagement review (against the customer's own ROE patterns)
- Annual joint roadmap session
- Direct access to product engineering on Slack-equivalent
- 24/7 break-fix for production engagements

CSE-to-customer ratio: 1:3 in Phase 3, 1:5 in Phase 6+. Not a billable line item; bundled.

## Marketing

**Audience.** Federal cyber leadership, CISOs at regulated commercial, technical directors at FFRDCs.

**Channels.**

- Long-form technical writing (founder substack, joint papers with design partners, case studies)
- Speaking only — no booths, no demo theaters; trust signal
- Federal trade press (FedScoop, Federal News Network, Breaking Defense)
- Targeted technical events (USENIX Security, IEEE S&P workshops on AI security)
- Open-source artifacts: signet, scope-as-code spec, ATT&CK navigator export tools

**Anti-channels.**

- No booth-and-swag conferences
- No "AI does hacking" Twitter discourse
- No leaderboard competitions
- No founder-personality TikTok / LinkedIn theatrics

The buyer reads federal trade press, technical papers, and word-of-mouth from peers. Not Twitter.

## Competitive positioning

See [14-COMPETITION.md](14-COMPETITION.md) for full teardown. GTM-level summary:

- **vs XBOW.** "Their leaderboard is impressive; their audit story for your AO is not. Try ours."
- **vs Horizon3 NodeZero.** "Cloud-only. Your enclave needs us, not them."
- **vs Pentera.** "Continuous validation, sure — but the audit chain is the difference at federal."
- **vs HackerGPT.** "That's a chatbot. We're a red team platform."
- **vs PentestGPT.** "Research project. We're production. Different category."

## Pipeline metrics

| Phase | Top of funnel (qualified intros / Q) | Pilots active | Pilots converted to enterprise |
|---|---|---|---|
| P1 | 8–12 | 1–2 | 0 |
| P2 | 12–18 | 4–6 | 1 |
| P3 | 20–30 | 8–10 | 3 |
| P4 | 30–50 | 12–15 | 6 |
| P5 | 50–80 | 18–25 | 10 |
| P6+ | 80+ | 25+ | 15+ |

Conversion expectations are conservative. Federal sales is patient money.

## Open questions

- **Open source community core.** Pro: trust signal, recruitment, ecosystem. Con: complicates moat. Recommendation: AGPL community core, commercial federal edition.
- **Reseller / partner mix.** When does indirect sales make sense? Recommendation: Phase 5+, never lose direct customer relationships.
- **International posture.** UK/AUS/CAN/NZ first; broader allies after. Export controls a hard constraint (see [EXPORT_CONTROLS.md](../EXPORT_CONTROLS.md)).
- **Bundling with mycelium.** Sell auspex+mycelium as one platform vs separate. Recommendation: separately licensed (auspex requires mycelium, mycelium has standalone value), bundled discount available.
