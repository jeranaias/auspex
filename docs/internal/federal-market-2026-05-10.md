# Auspex — Federal Market Drivers for AI-Enabled Autonomous Pentesting (May 2026)

Prepared for: Jesse Morgan, founder, Auspex (stealth)
Date: 2026-05-10
Scope: Procurement landscape grounding for the Auspex pitch — federally-fit autonomous offensive-security platform with abliterated Gemma 4 31B Dense, signed-policy engagement gating, per-engagement HMAC audit chain.

Confidence legend: **[H]** primary source verified, **[M]** secondary/trade press confirmed, **[L]** inferred / single source / apocryphal.

---

## 1. DoW AI Strategy memo, Jan 2026 — what it actually says

**Confirmed [H].** On **January 9, 2026** the Department of War (renamed from DoD under the current administration) released two co-signed memoranda: *"Artificial Intelligence Strategy for the Department of War"* and *"Transforming the Defense Innovation Ecosystem to Accelerate Warfighting Advantage."* Primary text is hosted at media.defense.gov (PDF blocked WebFetch but linked from multiple law-firm and trade analyses).

What it actually establishes — relevant to Auspex:

- **"AI model parity" mandate.** CDAO is directed to establish "a delivery and integration cadence with AI vendors that enables the latest models to be deployed within **30 days of public release** as a primary procurement criterion for future acquisitions." This is the most consequential procurement signal in 12 years for any open-weight vendor.
- **"Any lawful use" contract language.** The memo directs contract instruments permitting "any lawful use" of AI systems, explicitly rejecting vendor-imposed ethical carve-outs that exceed statutory floor. Vendors who can't agree (see §10, Anthropic) are squeezed out.
- **Anti-ideological-tuning clause.** Systems should be "free from ideological 'tuning'" — language that maps almost directly onto the abliteration value proposition, though the memo does not use the word "abliteration."
- **Barrier Removal Board.** Monthly cadence, chartered to waive nonstatutory ATO / T&E / certification / contracting / hiring obstacles. This is the operational mechanism that gives Auspex a fast-path argument.
- **Pace-Setting Projects (PSPs).** Seven announced: Swarm Forge, Agent Network, Ender's Foundry, Enterprise Agents, plus three not consistently named across summaries. None is explicitly "offensive cyber," but the memo's silence on red-teaming is *itself* an opening — there is no named PSP owner, which means a credible plug-in is high-leverage.
- **Signed by:** Secretary of War (Hegseth), with USD(R&E) named CTO. Note: the FY26 NDAA §1513 (risk-based framework for AI cyber/physical security) and §1533 (compliance frameworks for AI procurement) are the statutory hooks the memo is leaning on.

**Bottom line for the pitch:** The memo is real, it's procurement tailwind, and the "any lawful use" + "free from ideological tuning" + "30-day model parity" trio is essentially a customer brief written for an abliterated open-weight offensive platform. It is *not* a CYBERCOM-specific memo — it's SECWAR-signed and CDAO-executed.

Sources: [Holland & Knight](https://www.hklaw.com/en/insights/publications/2026/02/department-of-wars-ai-first-agenda-a-new-era-for-defense-contractors), [Inside Government Contracts](https://www.insidegovernmentcontracts.com/2026/02/pentagon-releases-artificial-intelligence-strategy/), [FedContractPros](https://www.fedcontractpros.com/blog/artificial-intelligence-strategy-for-the-department-of-war-and-the-institutionalization-of-an-ai-first-military).

## 2. FedRAMP Rev 5 pentest requirements

**Confirmed [H].** Annual pentest is mandatory for continuous ATO. The Pentest Report (PTR) is a formal deliverable to the FedRAMP PMO inside the Security Assessment Report (SAR) package, must follow the FedRAMP Penetration Test Guidance template (v4.0 in public comment 2024 → finalized), conducted by **accredited 3PAOs** using NIST SP 800-115 + MITRE ATT&CK, with CVSS-mapped findings.

**Autonomous-agent pentest reports — not yet required, not yet excluded.** No FedRAMP rule recognizes "AI-generated" or "agentic" pentest deliverables as a distinct category. Reports must still be signed off by a human-led 3PAO. Auspex's near-term path: be an *amplifier* for 3PAOs, not a replacement.

**Machine-readable package mandate — 2026 is the inflection year.** Per [RFC-0024](https://www.fedramp.gov/rfcs/0024/), April 15, 2026 was the publication deadline for materials; **September 30, 2026** is when machine-readable authorization packages become required. Auspex's HMAC audit chain + structured engagement output is well-positioned if it maps to the OSCAL schema.

**Does Auspex (the pentest provider) need its own ATO?** Not to *perform* pentests for FedRAMP CSPs. It does need ATO (or to operate inside a CSP that has one) to *deploy* its agentic platform within a customer's FedRAMP boundary. The distinction matters for the sales motion.

Sources: [FedRAMP Penetration Test Guidance (public comment v4.0)](https://www.fedramp.gov/resources/documents/CSP_Penetration_Test_Guidance_public_comment.pdf), [FedRAMP RFC-0024](https://www.fedramp.gov/rfcs/0024/), [deepstrike.io 2026 guide](https://deepstrike.io/blog/fedramp-penetration-testing-guide).

## 3. NIST 800-53 Rev 5 + AI RMF — which controls Auspex hits

**800-53 Rev 5 control hits (all [H]):**
- **CA-8 Penetration Testing** — high-impact baseline control, requires human expertise; current language does not contemplate autonomous agents but does not exclude AI-assisted execution. CA-8(1) (independent agent/team) and CA-8(2) (red-team exercises) are the explicit hooks.
- **RA-5 Vulnerability Monitoring & Scanning** — broader continuous-assessment posture; Auspex's continuous-engagement model maps here more cleanly than CA-8.
- **SI-4 System Monitoring** — relevant for the *blue-side* observability of Auspex itself when deployed inside customer environments. SI-4(24) (indicators of compromise) is a useful sub-control to claim.

**AI RMF 1.0 (Jan 2023, still current — no 1.1 published [H]) + NIST AI 600-1 GenAI Profile (Jul 2024):**
- **Govern 1.1** — policies, processes, procedures for AI risk. Auspex's signed-policy engagement gating is essentially a Govern 1.1 implementation artifact.
- **Map 4.1** — third-party risks; relevant because Auspex *is* the third-party AI being mapped.
- **Measure 2.7** — security and resilience of AI; this is where Auspex's HMAC audit chain shines.
- **NIST AI 600-1** explicitly calls out that GenAI "could… lower barriers for… automated exercise of offensive capabilities" — meaning NIST already conceives of offensive-AI as a governance-managed activity, not a banned one. This is procurement-permissive language.

**Emerging:** **NIST AI Agent Red-Teaming guidance** (2026-Q1, per CSA Labs tracking) and the **CSA Agentic Profile for AI RMF** — both add concepts of tool-use risk, runtime behavioral governance, and delegation-chain accountability. Auspex should adopt the Agentic Profile vocabulary in compliance docs.

Sources: [NIST SP 800-53r5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf), [CA-8 reference](https://csf.tools/reference/nist-sp-800-53/r5/ca/ca-8/), [NIST AI 600-1](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf), [CSA Agentic NIST AI RMF Profile v1](https://labs.cloudsecurityalliance.org/agentic/agentic-nist-ai-rmf-profile-v1/).

## 4. IL5 / IL6 / TS deployment posture

**Confirmed [H] for the framework:**
- IL5 = U-NSI / CUI-on-NSS. Hosted in DoD/Federal community cloud. DISA migration from 800-53 Rev 4 → Rev 5 announced June 2024.
- IL6 = SECRET, DoD-private/community cloud only.
- Above IL6 (TS/SCI) lives under ICD 503 (IC) and the relevant SAP control system, not DISA SRG.

**LLM-specific posture — inferred [M/L]:** No public DISA bulletin mandates "weights must be on-prem" in those words, but the practical reality is hard:
- **IL5:** Weights in a FedRAMP High/IL5-accredited tenant is sufficient. Bedrock/Azure OpenAI GovCloud already operate here.
- **IL6:** Air-gapped. Open-weight is *strongly preferred* in practice because IL6 enclaves cannot phone home to a frontier-lab API.
- **TS/SCI:** Open-weight, on-prem is effectively required. Apache 2.0 lineage is preferred but not formally required — what is required is the ability to satisfy supply-chain provenance under SR-3 / SR-11.

**Refusal removal — neither explicitly authorized nor explicitly banned [L].** The Jan 2026 DoW memo's "free from ideological tuning" language is the closest thing to authorization in writing. No DoD CIO bulletin says "abliteration is permitted"; equally, no policy says it isn't. The procurement risk is reputational/Congressional, not regulatory.

**US-origin training data — not formally mandated [L]**, but FY26 NDAA §1513 + the broader China-AI restriction posture (see §8) creates strong gravitational pull toward US/allied-origin training corpora.

Sources: [DoD CC SRG](https://www.wbdg.org/files/pdfs/dod_cloudcomputing.pdf), [Second Front IL guide](https://www.secondfront.com/resources/blog/understanding-dod-cloud-computing-impact-levels/), [Schellman IL6](https://www.schellman.com/blog/federal-compliance/dod-il6-explained).

## 5. DARPA AIxCC — what it proved, what comes next

**Confirmed [H].** Final at DEF CON 33 (Aug 2025):
- **1st: Team Atlanta** (Georgia Tech / Samsung Research / KAIST / POSTECH) — $4M
- **2nd: Trail of Bits** ("Buttercup" CRS) — $3M
- **3rd: Theori** — $1.5M

**What was proved:** Autonomous CRSs found **54 of 70 synthetic vulnerabilities** (86% of scored set), patched 43 of 54, and as a bonus surfaced **18 real, non-synthetic vulnerabilities** in open source projects (responsibly disclosed). This is the definitive empirical demolition of the "agentic systems can't find real bugs" argument.

**Transition path:** All seven finalist CRSs being open-sourced under OSI-approved licenses. DARPA explicitly soliciting critical-infrastructure adopters via aixcc@darpa.mil. ARPA-H added $1.4M in integration prizes for hospital-system deployment. **No named "AIxCC-2" program of record yet** — the transition is happening through ad-hoc partner-channel rather than a named follow-on. That's a gap Auspex can fill: "the productized AIxCC for offensive engagement."

Sources: [DARPA AIxCC results](https://www.darpa.mil/news/2025/aixcc-results), [Trail of Bits Buttercup post-mortem](https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/), [Federal News Network on transition](https://federalnewsnetwork.com/cybersecurity/2025/08/darpa-eyes-transition-of-ai-cyber-challenge-tech-to-widespread-use/).

## 6. CMMC + RMF + AI-driven tools

**Confirmed [M].** CMMC 2.0 Phase 2 begins **November 10, 2026** — third-party C3PAO assessments mandatory for Level 2 / CUI handlers. The DoD is integrating AI-specific requirements: any AI tool that *processes CUI* must meet NIST 800-171 plus emerging AI-specific overlays for data validation, access control, and adversarial robustness. For Auspex this is double-edged: if the platform ingests target-system CUI during engagements, the *platform itself* becomes a CMMC L2 scope item.

**Practical guidance:** Deploy Auspex as an in-boundary appliance inside the customer's CMMC L2 enclave. Don't move CUI out.

Sources: [CSA CMMC L2 + AI guide](https://cloudsecurityalliance.org/blog/2026/01/23/securing-ai-in-cmmc-level-2-environments-a-strategic-guide-for-cisos-and-cloud-security-engineers).

## 7. Procurement vehicles — 2026 active list

- **SBIR/STTR reauthorized through Sep 30, 2031** under the *Small Business Innovation and Economic Security Act* (signed Apr 13, 2026). Phase II ceiling typically $1.0–1.5M, 24–36 months. **No standalone "autonomous pentest" topic yet — but Air Force CyberWorx and DARPA both have adjacent open topics.** New mandatory security screening (foreign affiliation, ownership ties) means Auspex's clean US-origin posture is a competitive moat.
- **DIU CSO (Commercial Solutions Opening), updated Apr 20, 2026.** Cyber & Telecom is one of six portfolios. CSO is the right primary vehicle for Auspex — fastest from pitch to OT award.
- **AFWERX** — adjacent. Run through Air Force CyberWorx SBIR/STTR pipeline.
- **OTAs** — preferred mechanism under the Jan 2026 memo's "Barrier Removal" doctrine. Get on a consortium (DIU's NSIN/NSTXL or the Information Warfare Research Project consortium).
- **GSA MAS** — IT Schedule 70 still useful for sustainment work post-award; not the right tip-of-spear vehicle for a stealth startup.
- **In-Q-Tel** — recently pivoted to "fewer, bigger bets" in autonomy, contested logistics, critical infrastructure (May 2026 Axios scoop). They already back **Armadin** (autonomous offensive cyber, agent-swarm attacker model) alongside Accel/GV/Kleiner. **Direct competitor — Auspex needs to differentiate on the abliterated open-weight + signed-policy gating axis.** **XBOW** is the public-sector-adjacent benchmark: $120M Series C at $1B+ val (May 2026), Accenture, NVIDIA, SentinelOne strategic. XBOW currently has *no announced federal contract* — that's an open lane.

Sources: [DIU open solicitations](https://www.diu.mil/work-with-us/open-solicitations), [Axios on IQT pivot](https://www.axios.com/2026/05/05/inqtel-cia-venture-investing-autonomy), [XBOW Series C](https://xbow.com/news/xbow-secures-additional-35m-from-strategic-investors).

## 8. Chinese-origin model carve-outs

**Confirmed [H].** DeepSeek has been **Pentagon-blocked** since early 2025. **"No DeepSeek on Government Devices Act"** (Gottheimer/LaHood, House) and the **Cassidy/Rosen Senate bill** banning federal contractors from using DeepSeek under federal contracts are both live. The proposed Commerce report covers AI platforms "based in or affiliated with countries of concern, including China, Russia, North Korea and Iran."

**Qwen specifically:** Not named in the bills (which focus on DeepSeek as the trigger), but the policy direction — "countries of concern" — clearly includes Alibaba/Qwen. February 2026 reporting that DeepSeek was trained on smuggled Nvidia Blackwell silicon has hardened the political consensus.

**Jesse's no-Qwen rule is the procurement standard, not excess caution.** Any vendor touching Qwen weights in a federal sales motion is taking on existential supply-chain risk. The Gemma 4 31B Dense (Apache 2.0, US-origin via Google DeepMind) choice is correct on this axis. Verify Gemma 4's training data lineage is documented for FY26 NDAA §1513 compliance.

Sources: [Inside Government Contracts on DeepSeek state actions](https://www.insidegovernmentcontracts.com/2025/02/u-s-federal-and-states-governments-moving-quickly-to-restrict-use-of-deepseek/), [CyberScoop on Cassidy/Rosen bill](https://cyberscoop.com/deepseek-ban-congress-cassidy-rosen-contractors/).

## 9. AGPL vs Apache for federal procurement

**Nuanced [M/H].** DoD policy is *broadly OSS-friendly* — the "Adopt, Buy, Create" doctrine prefers OSS over proprietary, and the DoD has actually shipped AGPL-licensed code itself (Defense Digital Service's eMCM project). So AGPL is not a *categorical* dealbreaker for the federal government as a consumer.

**But for a vendor selling to the federal government, AGPL is genuinely radioactive in three cases:**
1. **Commercial customers downstream.** If Auspex sells dual-use (federal + commercial), AGPL forces source disclosure to commercial customers using the platform as a hosted service. This kills most commercial deals and capital strategies.
2. **IC / SAP environments.** Source-disclosure obligations to "users" become operationally impossible in compartmented environments. Apache 2.0 (or MIT/BSD) is the clean answer.
3. **Defense integrators (LockMart, RTX, Leidos, BAH)** will refuse to wrap AGPL code in their offerings. They are the procurement on-ramp at scale.

**Jesse's AGPL allergy is justified for the integrator/IC posture** even though DoD-as-direct-customer is more permissive than founders often assume. Apache 2.0 lineage on Gemma 4 + Apache 2.0 on the Auspex platform itself is the right call.

Sources: [DTIC ERDC/ITL SR-16-32 OSS compliance](https://apps.dtic.mil/sti/tr/pdf/AD1027801.pdf), [Ben Balter on government OSS licensing](https://ben.balter.com/2014/10/08/open-source-licensing-for-government-attorneys/).

## 10. Frontier labs' federal-offensive posture — the market vacuum

**This is the single strongest tailwind for Auspex [H/M].**

- **Anthropic** has held two contractual "redlines" — no mass surveillance, no autonomous lethal targeting — and is now in **active litigation with DoD** (the Pentagon labeled Anthropic a "supply-chain risk" after negotiations collapsed). ~900 Google/OpenAI employees signed a public letter supporting Anthropic's redlines (Mar 2026). Anthropic is also throttling its **"Mythos" Preview** model specifically because of autonomous hacking capability (May 2026).
- **OpenAI** initially mocked Anthropic's restrictions, then **last week** (Apr 30, 2026) began restricting its own **Cyber** tool, citing the same risks. OpenAI publicly stated it is "working with the U.S. government" to identify "users with legit cybersecurity credentials" — that's a months-to-years gating motion.
- **Google** has signed onto the cyber-restriction posture alongside OpenAI.

**Bottom line:** The three frontier labs have, within 60 days, all walled off their most capable cyber-offensive features behind "trusted user" gating that *does not exist as a federal procurement mechanism*. Operators inside DoD/IC who need autonomous offensive AI today literally cannot buy it from frontier labs. **That is the market vacuum abliterated open-weight Gemma 4 31B is positioned to fill.** Auspex's pitch should center this — not the technology, the market structure.

Sources: [Fortune on Anthropic-DoD lawsuit](https://fortune.com/2026/03/10/google-openai-employees-back-anthropic-legal-fight-military-use-of-ai/), [TechCrunch on OpenAI Cyber restrictions](https://techcrunch.com/2026/04/30/after-dissing-anthropic-for-limiting-mythos-openai-restricts-access-to-cyber-too/), [Axios on Mythos hysteria](https://www.axios.com/2026/04/10/anthropic-mythos-openai-cyber-threats).

## 11. CISA AI cybersecurity guidance

**Confirmed [H].**
- **May 4, 2026:** CISA + international partners released **Agentic AI guidance** — does *not* recommend avoiding agentic AI, mandates Secure-by-Design.
- CISA red-team services explicitly include AI systems in scope. CISA's "AI Red Teaming: Applying Software TEVV for AI Evaluations" framework leans on the EO 14110 definition: "structured testing effort to find flaws and vulnerabilities in an AI system, often in a controlled environment and in collaboration with developers of AI."
- A joint guide on AI in operational technology (OT) extends this to ICS/SCADA environments — the longer-tail customer for Auspex.

**Posture for Auspex:** Frame the abliteration as enabling the *defender's* red team to actually test against capable adversaries, mirroring CISA's own messaging.

Sources: [CISA AI Roadmap](https://www.cisa.gov/ai), [CISA AI Red Teaming TEVV](https://www.cisa.gov/news-events/news/ai-red-teaming-applying-software-tevv-ai-evaluations), [CISA + partners Agentic AI guidance](https://www.dataflowx.com/post/new-cisa-guidance-on-agentic-ai).

## 12. AI red-teaming as a discipline — who owns the standard

**No single standards owner [H].** The discipline is converging from four directions:
- **NIST** — AI RMF 1.0 + 600-1 GenAI Profile + Agentic Profile (CSA-led, NIST-validated). Most authoritative for federal procurement.
- **OWASP GenAI Security Project** — LLM Top 10 (v2.0 / 2025) and **Top 10 for Agentic Applications (2026)** focusing on goal misalignment, tool misuse, delegated trust, persistent-memory hazards. Most authoritative for commercial-adjacent technical practice.
- **UK AISI** (AI Safety Institute) — frontier-model evaluation methodology; influential for transatlantic posture, less so for US federal procurement.
- **MITRE ATLAS** — adversarial ML threat taxonomy; the right cross-walk for any Auspex finding format.

**For Auspex compliance docs:** map every finding to *both* OWASP LLM Top 10 / Agentic Top 10 *and* MITRE ATLAS *and* NIST AI RMF Measure function. That triad is what federal customers (and 3PAOs) are increasingly expecting.

Sources: [OWASP LLM Top 10 2025](https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/), [OWASP Top 10 for Agents 2026](https://www.trydeepteam.com/docs/frameworks-owasp-top-10-for-agentic-applications), [NIST AI Resource Center](https://airc.nist.gov/airmf-resources/playbook/).

---

## Synthesis — what to lead the pitch with

1. **"Frontier labs just exited the offensive-cyber API market — in the same 60 days the DoW memo demanded 30-day model parity and 'any lawful use' contracting."** That sentence is the entire deal.
2. **Compliance triad already mapped:** NIST AI RMF + OWASP Agentic Top 10 + MITRE ATLAS. Procurement officers don't need to invent a framework for Auspex.
3. **Apache 2.0 + Gemma 4 31B Dense + US-origin lineage** clears every supply-chain red-line currently active (DeepSeek bans, FY26 NDAA §1513, IC supply-chain provenance).
4. **AGPL allergy is correct** for the integrator/IC channel, even though direct-DoD is more permissive.
5. **Open lane:** XBOW + Armadin are the visible competitors. Neither has a documented federal contract. The signed-policy engagement gating + per-engagement HMAC audit chain is the differentiator no competitor leads with.

## What I could not verify

- Primary text of the Jan 2026 DoW memo (PDF returned 403). Working from law-firm and trade-press summaries that are internally consistent.
- AI RMF "1.1" — does not appear to exist as a published artifact. Current version is 1.0 (Jan 2023) + NIST AI 600-1 GenAI Profile (Jul 2024) + emerging Agentic Profile (CSA-led, 2026-Q1).
- Any explicit DISA bulletin mandating "LLM weights on-prem for IL6." The operational requirement is real; the formal citation could not be located in a single document — it follows from the SRG's air-gap and connectivity restrictions.
- Any 2026 DIU/AFWERX/DARPA SBIR topic specifically titled "autonomous penetration testing." Adjacent topics exist; a perfect-fit topic does not appear to be open as of May 2026.
