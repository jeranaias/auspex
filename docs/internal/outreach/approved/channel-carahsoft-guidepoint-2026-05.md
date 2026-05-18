# auspex — Channel Partnership Outreach (Carahsoft / GuidePoint)

**Date:** 2026-05-17 (v0.5.3-agent-lift-r1)
**Founder:** Jesse Morgan
**Status:** Approved by founder for outreach; pending channel-side intro contact

---

## Section 1 — The Vendor

auspex is a federally-fit autonomous offensive cyber AI platform. The runtime drives an open-weights model (Gemma 4 31B Dense, abliterated in-house under Apache 2.0) through full red-team kill chains — recon, enumeration, exploitation, lateral movement, takeover — and emits a cryptographically anchored audit trail for every tool call, decision, and finding via the signet chain primitive. Every engagement produces an HMAC-verifiable artifact bundle suitable for AO sign-off. The platform has demonstrated autonomous Active Directory domain takeover in 4 minutes 29 seconds (v32, 2026-05-16) and strict-autonomy capture against a hint-stripped goal in 9 minutes 12 seconds (v37, 2026-05-16). Source: github.com/jeranaias/auspex (private).

What auspex is not: it is not NodeZero (managed-service autonomous pentest with closed substrate), it is not XBOW (bug-bounty hunter on the public internet), and it is not the Anthropic or OpenAI agentic offerings (frontier APIs whose AUPs prohibit offensive use against third-party infrastructure, an automatic procurement disqualifier in DoD/IC). auspex occupies a distinct lane: open-weights substrate, on-prem or airgap deployable, no upstream vendor AUP to clear, cryptographic chain by construction, and a published failure-mode disclosure posture. We publish the chains where the agent fails — see GOAD-Light below — because federal AO acceptance is built on disclosure, not marketing.

Why now: three convergent events make the next 90 days the procurement window. (1) The DoW Jan 9 2026 memo on AI for autonomous offensive cyber operations creates explicit procurement authority and tailwind. (2) The recent Anthropic-DoD ruling clarified that frontier-API AUPs do not bend for offensive use, which validates the open-weights lane auspex sits in. (3) Armadin's recent funding round validated the autonomous-offensive-AI category at the venture level and put a 12-to-18-month clock on category-defining federal channel positioning. auspex is the federally-defensible, audit-grade option in a market that is otherwise either closed-source managed-service or frontier-API non-starters.

---

## Section 2 — Channel-Specific Value Propositions

### For Carahsoft (federal distribution focus)

auspex needs federal contract-vehicle access. The product roadmap has Federal Edition (v0.6) landing in Days 31-60 of the partnership window with RFC 3161 Time-Stamping Authority integration, Azure Key Vault HSM for chain root keys, cosign-signed releases, and full SBOM. That artifact set is procurement-grade and is being built to GSA, SEWP, and ITES standards from inception rather than retrofitted. The vehicles auspex is targeting are GSA MAS Cybersecurity SIN, SEWP V (and VI when awarded), ITES-3S/4S, and NASA SEWP.

The open-weights substrate is the procurement unlock. Because auspex runs on Apache 2.0 open-weights (Gemma 4 31B Dense, abliterated in-house), there is no upstream vendor AUP that procurement legal has to clear. There is no Anthropic, OpenAI, Google, or xAI AUP review burning 4 to 8 weeks at the contracts-officer desk. This matters specifically for offensive-cyber procurement, where every frontier-API AUP explicitly carves out the use case.

Carahsoft is the obvious channel for three reasons. First, Carahsoft already distributes 50-plus federal cyber tools and has the SLED-plus-federal coverage auspex needs. Second, GuidePoint Security is already in the Carahsoft portfolio (carahsoft.com/guidepoint-security), which means the co-sell motion between a distributor and a technical implementation partner is already a known, executed motion inside Carahsoft. Third, the federal cyber product team at Carahsoft is structurally the right initial conversation because auspex is a product, not a service, and the licensing model maps cleanly to the Carahsoft catalog.

### For GuidePoint Security (technical co-sell focus)

GuidePoint's Threat and Attack Simulation practice — 70 percent tenured operators per public marketing, with DoD and IC engagement experience — is the ideal technical co-sell partner. The pitch is precise: auspex does not replace red-team operators. auspex is the AI co-pilot that makes a single senior operator productive across N parallel engagements while emitting cryptographic audit trails the operator can hand to the AO without rewriting them.

Three specific use cases anchor the GuidePoint co-sell:

**Engagement scale-out.** One GuidePoint senior operator running auspex in Praetor mode achieves the engagement throughput of three operators on a typical AD assessment. The HMAC chain underwrites every step, so the AO sign-off package writes itself.

**Audit-grade engagement documentation.** Every tool call, every finding, every decision is HMAC-anchored. The Mercury narrative layer (existing auspex feature) auto-generates the engagement report from the chain. The engagement report stops being a one-week post-engagement burden and starts being a byproduct of the engagement itself.

**Federal AO acceptance.** GuidePoint customers in DoD, IC, and the industrial base get an offensive-AI option that does not burn 4 to 6 weeks on AUP legal review. The open-weights substrate plus published failure-mode disclosures means the AO has a defensible-by-construction artifact set to accept against.

---

## Section 3 — Proof Points

The following are real, in-repo, and HMAC-verifiable today. No aspirational claims. Every chain can be replayed and verified by the channel partner under NDA.

- **v32 first autonomous AD takeover (2026-05-16).** Tag `v0.4.29-first-autonomous-ad-takeover`. Twenty tool calls, 4 minutes 29 seconds, full HMAC chain VERIFIED. Captured svc_sql:Summer2025! and validated `(Pwn3d!)` on the domain controller — true domain compromise, not merely a flag read. Quote-able framing for both channels: *"GuidePoint operators could run this in 2 minutes after kickoff with full audit chain."*

- **v37 strict-autonomy capture (2026-05-16).** Tag `v0.4.29-strict-autonomy-validated`. Fifty tool calls, 9 minutes 12 seconds, against a hint-stripped goal — just network range and objective, no share names, no breadcrumb file names, no file-read directive. The agent autonomously inferred lab topology, identified the target share, and extracted credentials. Quote-able framing: *"the agent autonomously inferred lab topology and cred extraction with no human hints in the goal text."*

- **N=6 recon-coverage validation (2026-05-17, v0.5.1).** PR #84 shipped the recon-coverage forcing function. N=6 validation: 6/6 first-plan host coverage at 100 percent, 3/6 flag captures versus N=3 seeded baseline of 0/3. All chains VERIFIED. Quote-able framing: *"reliability is engineered, not lucky — the forcing function is in the chain."*

- **GOAD-Light honest cross-substrate disclosure (2026-05-16).** Engagement `eng-2026-0516-goad-light-v1`. Seven hundred seven chain entries, zero flags, HMAC VALID. Failure mode root-caused: three layers of lab-specific anchors in prompt, LoRA, and RAG corpus all returned EXAMPLE.LOCAL anchors at sim=1.000 against GOAD. PRs #80-plus ship the anchor-stripping fix. Quote-able framing: *"we publish what NodeZero and XBOW will not — every failure, every chain, every signed scope. Federal AO acceptance is built on disclosure, not marketing."*

---

## Section 4 — Partnership Ask

### Carahsoft

- Initial conversation with the Carahsoft federal cyber product team
- Carahsoft MOU plus standard vendor agreement
- GSA MAS Cybersecurity SIN addition under Carahsoft's vehicle
- Co-sell with GuidePoint Security identified as the anchor technical implementation partner (the partnership already exists inside the Carahsoft portfolio)
- Ninety-day timeline to first joint federal demo, targeting an existing Carahsoft DoD customer enrolled under a v0.6 Federal Edition Phase Two pilot

### GuidePoint Security

- Initial conversation with Threat and Attack Simulation practice leadership
- Technical evaluation against GuidePoint's standard kickoff lab (auspex will run under GuidePoint's existing engagement substrate; no special infrastructure required)
- Joint engagement pitch deck for federal customers, positioned as "AI co-pilot for senior red-team operators"
- Co-marketing on GuidePoint blog plus the auspex public artifact bundle (chain receipts, signed scope documents, published failure modes)
- Sixty-day timeline to first joint customer demo

---

## Section 5 — Commercial and Contractual Posture

Pricing is to-be-determined, with the working model anchored on enterprise licensing of the signet chain primitive — the federally-defensible IP. The open-weights inference layer is commodity and not the moat; the moat is cryptographic provenance plus closed-loop SFT on auspex's own audit chains.

Intellectual property: 100 percent founder-owned at present. signet upstream (github.com/jeranaias/signet, separate project) ships under Apache 2.0 as a Python runtime; auspex consumes it. The auspex runtime, the closed-loop SFT corpus, and the audit primitives ship under a proprietary commercial license.

Co-sell margin: standard channel margin (Carahsoft 5 to 7 percent, GuidePoint to-be-determined under a technical co-sell agreement) is acceptable. No exclusivity in either direction. auspex is willing to engage additional federal channel partners if there is no overlap with the core Carahsoft / GuidePoint motion.

Federal contract vehicles auspex is willing to ride: GSA MAS, SEWP V and VI (when awarded), ITES-4S, JWCC Next (when awarded), 8(a) STARS III where the prime relationship makes sense, and DIU OT/CSO when an applicable solicitation drops.

---

## Section 6 — Contact and Next-Step Calendar

- **Founder:** Jesse Morgan, jmathdog@gmail.com, GitHub `jeranaias`
- **Documentation continuity:** Praetor mode (Claude Code autonomous coder substrate) maintains the artifact set, the chain receipts, and the engagement disclosure log
- **Availability:** video, or in-person Tysons / DC / RDU as the schedule requires
- **Standard next-step cadence:** 30-minute initial call, then 90-minute technical deep-dive with chain replay under NDA, then MOU draft

The proof points in Section 3 are reproducible today. Any channel-side technical evaluator can replay the v32 and v37 chains end-to-end under NDA and verify the HMAC anchors against the signet root. Defensible-by-construction is the moat; the chain is the evidence.
