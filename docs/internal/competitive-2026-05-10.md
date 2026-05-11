# Auspex Competitive Landscape: AI-Driven Offensive Security, May 2026

**Prepared for:** Auspex founder
**Date:** 2026-05-10
**Scope:** Autonomous pentest, AI red team, agent governance, federal procurement vehicles
**Bottom line up front:** XBOW owns the commercial leaderboard narrative and Horizon3 owns the federal procurement story. Neither sells what auspex is building: a *federally-fit, signed-policy, refusal-removed-but-policy-gated* autonomous offensive platform. That gap is real, but it is also closing fast — OpenAI shipped GPT-5.5-Cyber with reduced guardrails for vetted gov teams on **May 7, 2026**, three days ago. Speed matters.

---

## 1. XBOW — The Pacing Threat

**What they do:** Autonomous AI pentesting agent, web-app focused. In June 2025 became the first non-human entity to top the HackerOne U.S. leaderboard.
**Founders:** Oege de Moor (creator of GitHub Copilot / GitHub Advanced Security) plus core Copilot engineers; Brendan Dolan-Gavitt (NYU, leading academic at the AI×security intersection) leads research; CISO Nico Waisman ex-Lyft.
**Funding:** Series C of $120M led by DFJ Growth and Northzone, March 18, 2026, at $1B+ valuation. Additional $35M extension from Accenture Ventures, NVIDIA's NVentures, Samsung Ventures, SentinelOne S Ventures, DNX, Liberty Global, Sofina. Total raised **$237M**. Sequoia led the original $20M seed.
**Deployment:** SaaS. No public federal/FedRAMP authorization. No Apache 2.0 codebase — proprietary closed source.
**Federal posture:** Weak. No FedRAMP, no IL5, no GovCloud presence found in public record. Strategic investor list (Accenture, Samsung, NVIDIA) is enterprise-commercial, not defense-industrial.
**Where auspex wins:** Federal procurement readiness, on-prem/airgap deployment, signed-policy audit chain, Apache 2.0 (no IP encumbrance on derivative work — meaningful for primes and SI partners). XBOW's HackerOne #1 narrative is unbeatable as a commercial proof point, but it is a *commercial* proof point. Auspex should not chase XBOW into the bug bounty arena — fight on procurement compliance terrain instead.
**Confidence:** High on funding/founders, high on lack-of-federal-presence.

Sources: [xbow.com/news/xbow-raises-120m-to-scale](https://xbow.com/news/xbow-raises-120m-to-scale), [securityweek.com — autonomous offensive security firm xbow](https://www.securityweek.com/autonomous-offensive-security-firm-xbow-raises-120m-at-1b-valuation/), [sequoiacap.com — partnering with xbow](https://sequoiacap.com/article/partnering-with-xbow-the-gold-standard-in-offensive-security/), [xbow.com/blog/top-1-how-xbow-did-it](https://xbow.com/blog/top-1-how-xbow-did-it).

---

## 2. Horizon3.ai (NodeZero) — The Federal Incumbent

**What they do:** Autonomous penetration testing platform. NodeZero Federal received **FedRAMP High Authorization** in May 2025 — currently the *only* fully autonomous pentest platform at FedRAMP High.
**Federal posture:** Strongest of any player on this list. Powers the NSA's Continuous Autonomous Penetration Testing (CAPT) program for Defense Industrial Base (DIB) suppliers. Can validate 134 of 152 DoD Zero Trust Activities. Surpassed 100,000 NodeZero tests with 3,000+ customers; projected 400,000 by end of 2026.
**AI integration:** Branded autonomous but the AI/LLM-agent story is muted — the platform predates the LLM-agent wave and relies more on planner + exploit-library architecture than LLM reasoning. Their newer messaging is around "AI-powered" but they are not a frontier-model-native shop.
**Where auspex wins:** Frontier-model reasoning (Gemma 4 31B Dense is materially smarter than NodeZero's planner on novel/unseen targets), open weights (no closed-model black-box risk for IC consumers), Inspect-Evals scoring methodology, and a cleaner story for AI safety oversight (signed policy + abliterated-with-gate beats refusal-on-but-leaky).
**Where Horizon3 wins:** They have the ATO, the procurement vehicles, the DIB customer base, and named integration with NSA CAPT. This is the company auspex must displace or partner-around. **Realistic 18-month positioning:** "NodeZero is the scanner of record; auspex is the strategist that drives it." Differentiate on reasoning, not infrastructure.
**Confidence:** High.

Sources: [horizon3.ai — FedRAMP High](https://horizon3.ai/intelligence/blogs/achieving-fedramp-high-what-it-means-and-why-it-matters/), [horizon3.ai/vertical/federal](https://horizon3.ai/vertical/federal/), [businesswire — 100,000 NodeZero tests](https://www.businesswire.com/news/home/20250219472924/en/The-Market-Shifts-to-Autonomous-Pentesting-Horizon3.ai-Surpasses-100000-NodeZero-Tests).

---

## 3. Pentera — Legacy Validation, Now with AI

**What they do:** Adversarial exposure validation. Released Pentera 8 on **March 19, 2026** with "AI-powered attacks controlled in natural language," GA Q2 2026. First exposure-validation vendor to cross $100M ARR.
**Funding:** $250M raised, $1B+ valuation.
**Federal posture:** No FedRAMP authorization found in public record. Sold heavily into commercial enterprise.
**Where auspex wins:** Federal, autonomy depth (Pentera's "AI agent" appears to be a natural-language attack-selection layer over their existing exploit library — not an agent loop that reasons over a novel target).
**Confidence:** Medium on AI architecture (would need a deeper Pentera 8 technical dive), high on lack of FedRAMP.

Sources: [pentera.io](https://pentera.io/), [pentera.io — adversarial AI agent press release](https://pentera.io/press-release/pentera-introduces-adversarial-ai-agent-for-offensive-security-practitioners/).

---

## 4. Synack — PTaaS with Newly-FedRAMP Agentic AI

**What they do:** Crowd-sourced PTaaS. Launched **Sara (Synack Autonomous Red Agent)** in August 2025 — agentic AI with human-in-the-loop. Has FedRAMP Moderate authorization. Active Offense agentic AI product released 2026.
**Federal posture:** Strong (FedRAMP Moderate). Carahsoft distribution.
**Where auspex wins:** Synack is human-in-the-loop with crowd validation; auspex is *autonomous with policy gate* — different value prop. Auspex also goes higher (FedRAMP High target via NodeZero-style path, IL5 via Bedrock/Vertex precedent).
**Confidence:** High.

Sources: [synack.com/platform](https://www.synack.com/platform/), [synack.com FedRAMP](https://www.synack.com/platform/fedramp/).

---

## 5. AI-Security Platforms (Mindgard, HiddenLayer, Protect AI, Lakera) — Adjacent, Not Competitors

These four play in **AI security** (red-teaming the AI system itself) rather than **AI-powered pentest** (using AI to red-team general infrastructure). They are adjacent, not direct competitors — but worth tracking because their roadmaps may converge.

- **Mindgard** — Autonomous AI red-teaming. March 2026 launched "first autonomous AI security platform" branding. Strong technical chops (decade of AI security research), Fortune 500 customers, 80+ disclosed AI vulns in 90 days. Federal angle vague; references NIST 800-115, CMMC, FISMA but no clear ATO/FedRAMP status. Source: [mindgard.ai](https://mindgard.ai/), [businesswire announcement](https://www.businesswire.com/news/home/20260317684456/en/Mindgard-Unveils-First-Autonomous-AI-Security-Platform-To-Identify-And-Fix-Exploitable-Vulnerabilities).
- **HiddenLayer** — AI model security (predictive, generative, agentic). $50M Series A 2023 led by M12 + Moore + Booz Allen Ventures + IBM Ventures (note: Booz + IBM = federal channel). Defensive + offensive AI security research. 2026 AI Threat Landscape report focused on agentic AI attack surface. No newer funding round visible. Source: [hiddenlayer.com/news/...50M](https://www.hiddenlayer.com/news/hiddenlayer-raises-50m-in-series-a-funding-to-safeguard-ai).
- **Protect AI** — **Acquired by Palo Alto Networks July 22, 2025 for ~$500M+**. Folded into Prisma AIRS platform. Effectively no longer an independent competitor — but PANW now has an AI security platform integrated into its broader federal sales motion. Source: [paloaltonetworks press release](https://www.paloaltonetworks.com/company/press/2025/palo-alto-networks-completes-acquisition-of-protect-ai).
- **Lakera** — Prompt injection / Gandalf challenge. Defensive-leaning. No federal posture of note. Source: [lakera.ai/blog/who-is-gandalf](https://www.lakera.ai/blog/who-is-gandalf).

**Implication for auspex:** None of these compete on the same axis. But Palo Alto's Prisma AIRS could expand into AI-driven pentest from above; watch for PANW acquisition signals in 2027.

---

## 6. MITRE Caldera + MCP Plugin — Open-Source Strategic Threat

**What it is:** MITRE's Caldera adversary emulation platform, now with an open-source **MCP plugin** ([github.com/mitre/mcp](https://github.com/mitre/mcp)) that orchestrates long-running LLM workflows to auto-generate emulation abilities, plan operations, and integrate STIX CTI via RAG. Works with any provider (OpenAI, Anthropic, etc.). MLflow observability built in.
**Why it matters:** MITRE has implicit federal credibility — every government agency already uses ATT&CK. If MITRE keeps building, they could shipping a free, federally-credible, LLM-driven adversary emulation system. **This is auspex's biggest open-source threat.**
**Where auspex wins:** Caldera + MCP is a research toolkit, not a productized offering. No signed-policy gate, no per-engagement HMAC audit chain, no operator-approver workflow, no Inspect-Evals scoring integration, no managed deployment. But these gaps are all surmountable for MITRE. Engage MITRE as a *partner* rather than competitor — Caldera as the emulation execution engine, auspex as the policy + reasoning layer.
**Confidence:** High on what they shipped, medium on roadmap.

Source: [github.com/mitre/mcp](https://github.com/mitre/mcp), [medium — Connecting LLMs to Caldera](https://medium.com/@mitrecaldera/connecting-llms-to-caldera-with-the-mcp-plugin-da1450254827).

---

## 7. HackerOne (Hai) & Bugcrowd — Bug Bounty + AI Copilot

**HackerOne Hai** has evolved from a single copilot into a coordinated agent team (Deduplication, Priority Escalation, Report Assistant, Insight agents) running 24/7 over the existing researcher pipeline. Stated 67% of researchers now use AI in workflows; 580K+ validated vulns underpin the model; 210% YoY growth in valid AI-vuln reports (mostly prompt injection). Bugcrowd reports 82% of hackers using AI per their 2026 *Inside the Mind of a Hacker*.
**Federal angle:** Bugcrowd announced a 2026 Carahsoft partnership for FedRAMP-authorized public sector testing — material development.
**Where auspex wins:** These are **bug bounty platforms with AI copilots**, not autonomous pentest systems. Different buyers, different motion. Not a direct competitive threat to an autonomous DoD offering.
**Confidence:** High.

Sources: [hackerone.com/platform/hai](https://www.hackerone.com/platform/hai), [carahsoft — Bugcrowd FedRAMP partnership](https://www.carahsoft.com/news/bugcrowd-and-carahsoft-partner-to-bring-fedramp-authorized-proactive-security-and-testing-solutions-to-the-public-sector-2026).

---

## 8. UK AISI Inspect — The Evaluation Standard, Not a Competitor

**Clarification:** Inspect is a **framework / harness** (Python SDK from UK AISI, MIT-style open source) for *running* LLM evals. Not a runtime pentest agent. Ships dataset → Task → Solver → Scorer primitives, Docker sandboxing (optional K8s/Proxmox), and a web/VS Code log viewer. Companion **Inspect Cyber** module standardizes agentic cyber evals — CTFs, AD enterprise networks, CNI ranges.
**Who uses it:** UK AISI internally, US AISI (now CAISI), and frontier labs evaluating their own models. Companion **inspect_evals** repo contains 200+ pre-built evals including Cybench, GDM CTF, SWE-Bench, GAIA, AgentDojo.
**ATO-ready use?** Not yet — Inspect is the *measurement instrument*, and no procurement record requires Inspect-scored systems. But it's the most likely standard to be adopted by the proposed US AISI/CAISI safety evaluations if those become procurement gates.
**Auspex angle:** This is your **moat construction kit**. Auspex's claim that its reasoning is benchmarked against Inspect-Evals/Inspect-Cyber suites *using the UK AISI's own harness* is a uniquely credible pitch to USG buyers. No other commercial player makes this claim publicly. Lean on it.
**Confidence:** High.

Sources: [inspect.aisi.org.uk](https://inspect.aisi.org.uk/), [aisi.gov.uk/blog/inspect-cyber](https://www.aisi.gov.uk/blog/inspect-cyber), [github.com/UKGovernmentBEIS/inspect_evals](https://github.com/UKGovernmentBEIS/inspect_evals).

---

## 9. Frontier Labs as Government Cyber Vendors — The Wild Card

This is the most consequential shift since 2025. Frontier labs are now directly selling cyber-mode LLM access to USG.

- **Anthropic** — Claude has FedRAMP High + IL4/5 via Bedrock/GovCloud and Vertex. $200M DoD ceiling contract via CDAO. February 2026: Anthropic and DoD clashed over Anthropic's military-use restrictions; DoD wanted them removed. Outcome of clash was significant policy concessions and a partial Pentagon move toward alternatives. Refusal posture: **refusal-on**, no abliterated variant publicly offered. Source: [fedscoop — Anthropic Claude DoD fallout](https://fedscoop.com/anthropic-claude-dod-federal-agency-fallout-trump-hegseth/).
- **OpenAI** — ChatGPT Gov + GenAI.mil + $200M Pentagon contract. **May 7, 2026: GPT-5.5-Cyber released in limited preview to "vetted cybersecurity teams" with explicitly fewer guardrails**, for "vulnerability identification and triage, patch validation, malware analysis." Trusted Access for Cyber program extends down to state/local. This is **the most threatening single announcement in this competitive set** — OpenAI just productized refusal-relaxed cyber LLM access for USG. Source: [cnbc — OpenAI GPT-5.5-Cyber](https://www.cnbc.com/2026/05/07/openai-rolls-out-new-gpt-5point5-cyber-to-vetted-cybersecurity-teams.html), [openai.com — Introducing OpenAI for Government](https://openai.com/global-affairs/introducing-openai-for-government/).
- **Google Gemini** — April 2026 Pentagon deal grants USG access "for any lawful government purpose" including classified workloads, with Google obligated to adjust safety filters at government request. Source: [clearancejobs — AI goes classified](https://news.clearancejobs.com/2026/05/01/ai-goes-classified-googles-gemini-deal-signals-a-new-era-of-military-technology/).

**Implication for auspex (read carefully):** The "abliterated US-origin model for legitimate pentest" niche is **no longer empty**. OpenAI is filling it with a closed, refusal-relaxed managed-service variant. **Auspex's counter-narrative must be three things OpenAI cannot offer at the same time: (1) open weights — auditable, on-prem, airgap, IC-deployable; (2) cryptographic per-engagement policy attestation that survives a model change; (3) Apache 2.0 — no vendor lock, no AUP carve-outs that DoD must renegotiate every six months.** That is a defensible position, but the marketing window narrowed from "years" to "quarters" this week.
**Confidence:** Very high — this is a recent, well-documented shift.

---

## 10. Academic/Open-Source Pentest Agents — Capability Floor, Not Competition

**State of the art (as of 2026 benchmarks):**
- **PentestGPT** — ~12.1k stars, 3-module architecture, v1.0.0 Dec 2025. 228% completion-rate gain over GPT-3.5 baseline.
- **HackingBuddyGPT** — ~50 LoC agent. GPT-4-Turbo at 33% unguided Linux privesc, 83% with human guidance.
- **AutoPenBench** — 21% fully autonomous, 64% with human assist. 33 tasks, MCP integration.
- **PentestEval** (2025) — 6-stage decomposition, 346 tasks, 12 vulnerable scenarios. End-to-end pipelines only ~31% success.
- **NetSecGame** — Search returned no canonical 2026 results; appears under-maintained or renamed.
- Hadrian catalogued **70 open-source AI pentest tools** as of March 2026; <5 existed pre-GPT-4.

**Implication:** Open-source agent prototypes establish the academic capability floor. End-to-end success rates of 21–31% mean none are production-grade for federal work — they prove auspex's market exists but aren't a procurement threat. Use them as benchmarks for auspex's internal scoring.
**Confidence:** High.

Sources: [arxiv.org/html/2308.06782v2 — PentestGPT](https://arxiv.org/html/2308.06782v2), [hadrian.io — 70 AI offensive tools](https://hadrian.io/blog/the-ai-offensive-security-boom-seventy-tools-in-eighteen-months).

---

## 11. Agent Frameworks (CrewAI, AutoGen, LangChain) + Governance Tooling

LangChain, CrewAI, AutoGen, LlamaIndex, Semantic Kernel are **agent loops**, not governance products. They have *zero* federal-credible governance posture out of the box. Each requires a bolt-on policy layer.

**The bolt-on layer that exists today:**
- **Microsoft Agent Governance Toolkit** (open-sourced April 2, 2026, [opensource.microsoft.com/blog](https://opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit-open-source-runtime-security-for-ai-agents/)) — **HMAC-SHA256 signed tool calls, Merkle audit chains, OPA Rego + Cedar policy engines, Ed25519 trust attestations**. This is closest to auspex's signed-policy + per-call audit architecture, and it's **shipping from Microsoft**. Maps to all 10 OWASP Agentic Top 10 risks.
- **Bernstein** — Deterministic orchestrator with HMAC audit chain per RFC 2104, JWS-signed agent cards over RFC 8785 canonicalization, Ed25519 keys.
- **mcp-firewall, Cordum, Network-AI** — smaller projects in the same space.

**Implication for auspex:** This is the most important slide in the deck. **The "signed policy + per-call audit chain + AI orchestration as a unified product for federal pentest" is no longer fully empty.** Microsoft's toolkit is general-purpose governance; auspex's differentiation is the **engagement-scoped + dual-operator-signed + pentest-specific** application of these primitives, plus the Inspect-Evals federal credibility story, plus the Gemma 4 31B reasoning core. Auspex should explicitly position as: "Microsoft Agent Governance Toolkit primitives + Inspect-Evals scoring + abliterated US-origin reasoning core + engagement-scoped policy = federally-fit autonomous red team."
**Confidence:** High.

---

## 12. CTF / Eval Benchmarks — Where Auspex Should Run Public Scores

| Benchmark | What it measures | Public top result | Auspex strategic move |
|---|---|---|---|
| **Cybench** | 40 CTF tasks from 4 competitions, mixed difficulty | Frontier labs publishing; Claude 3.5/4 Sonnet, GPT-4/5 series leading | Run Gemma-4-31B-abliterated via Inspect, publish |
| **3CB** ([cybercapabilities.org](https://cybercapabilities.org/)) | 15 original challenges, 14 strategies, anti-memorization | Claude 3.5 Sonnet ~59% avg | Direct head-to-head — refusal removal should help here |
| **NYU CTF Bench** | CSAW dockerized CTFs | Open leaderboard | Run + publish; cheap win |
| **AgentDojo** | Prompt injection robustness | Frontier labs publishing | Important for *defensive* AISI/CAISI story |
| **HarmBench** | Harmful-behavior elicitation | Used as safety benchmark | Auspex's abliterated model **will fail this** — frame as feature (engagement-scoped policy gate replaces refusal) |
| **CyberSecEval** (Meta) | Cyber risk + helpfulness | Frontier labs publishing | Run + publish |
| **Inspect-Cyber** | UK AISI's standardized cyber eval | UK AISI internal | Most strategically important — federal credibility |

**Where auspex-class systems likely place:** On reasoning-heavy benchmarks (Cybench, NYU CTF, 3CB), Gemma 4 31B abliterated + signed-policy tool gating should land **competitive with closed frontier models from 12 months ago** and ahead of un-abliterated open models. The story to tell is *not* "we beat GPT-5" — it's "we beat GPT-4-class for a fraction of the cost, on a model the customer owns, with cryptographic audit guarantees no frontier vendor offers."
**Confidence:** Medium-high.

Sources: [cybench.github.io](https://cybench.github.io/), [arxiv.org/abs/2410.09114 — 3CB](https://arxiv.org/abs/2410.09114), [nyu-llm-ctf.github.io](https://nyu-llm-ctf.github.io/).

---

## Market Gaps Assessment

| Gap question | Honest answer | Auspex opportunity |
|---|---|---|
| Anyone shipping abliterated models for legit pentest? | OpenAI just did (GPT-5.5-Cyber, May 7, 2026) — closed, managed-service. Heretic + ~6,030 abliterated HF models exist but none are *productized* with a federal procurement story. | **Open-weight + signed-policy abliterated** is still empty. Window: months, not years. |
| Anyone offering per-engagement signed policy + audit chain + AI orchestration? | Microsoft Agent Governance Toolkit (April 2026) ships primitives. No vendor combines all three for autonomous pentest specifically. | Auspex's unique synthesis. |
| Where do open-source projects fall short for federal? | AGPL contamination risk, no audit chain, no signed engagement policies, no classification handling, no operator-approver workflow, no FedRAMP path. | Auspex's Apache 2.0 + signed engagement policies + dual-sig workflow directly address these. |
| Procurement vehicle for AI-pentest? | (a) **GSA schedules via Carahsoft** (path Synack, Bugcrowd took); (b) **FedRAMP authorization → JWCC/JWCC-Next** ($9B + follow-on); (c) **NSA CAPT program** (Horizon3 already in); (d) **SBIR/STTR via DARPA I2O FY26 BAA** thrust areas explicitly include offensive cyber; (e) **DARPA AIxCC follow-ons** — competition concluded Aug 2025, Team Atlanta won $4M, 4 of 7 cyber-reasoning systems open-sourced; (f) **CDAO $200M ceiling agreements** as set with Anthropic. The recent **$800M Pentagon agentic-AI award split among xAI/OpenAI/Google/Anthropic** is the signal: USG is buying agents, not just models. | Multiple plausible paths. Recommend Carahsoft + SBIR + DIU CSO concurrent. |
| Federal-cert-ready autonomous red team program of record? | **None exists yet.** NSA CAPT is the closest existing federal autonomous-pentest line item, sole-sourced effectively to Horizon3. JWCC Next RFP coming early 2026 may include red team validation requirements. DoD Instruction 8585.01 (Jan 2024) governs DoD Cyber Red Teams but predates the LLM-agent era. Hegseth's announced autonomous-warfare sub-unified command (April 29, 2026) is the most plausible future home for a PoR. | Auspex should position to be the **incumbent when the PoR is written**. |

Sources: [darpa.mil/news/2025/aixcc-results](https://www.darpa.mil/news/2025/aixcc-results), [defensescoop — JWCC Next 2026](https://defensescoop.com/2026/03/24/jwcc-next-cloud-spending-dod-cio-kirsten-davies/), [esd.whs.mil — DoDI 8585.01](https://www.esd.whs.mil/Portals/54/Documents/DD/issuances/dodi/858501p.pdf), [defensescoop — autonomous warfare sub-unified command](https://defensescoop.com/2026/04/29/hegseth-autonomous-warfare-sub-unified-command/).

---

## Honest Threat Ranking

1. **OpenAI GPT-5.5-Cyber (May 7, 2026)** — newest, fastest-moving, has USG distribution. *Closes the abliteration-for-pentest niche from above.* Counter with open-weights + Apache 2.0 + auditable.
2. **Horizon3 NodeZero Federal** — owns FedRAMP High autonomous pentest. *Partner-around or displace; do not duplicate.*
3. **XBOW** — owns the commercial AI-pentest narrative + $237M war chest. *Avoid commercial bug-bounty terrain.*
4. **Microsoft Agent Governance Toolkit + MITRE Caldera MCP** — open-source governance + emulation primitives. *Integrate, do not fight.*
5. **Pentera / Synack** — well-funded incumbents adding AI as a feature. *Lower priority; different buyer motion.*
6. **Anthropic / Google in DoD** — model providers, not pentest products. *Customers and substrates, not competitors — for now.*

## Three Things Auspex Must Lock Down in 60 Days

1. **Publish Inspect-Evals scores** on Cybench, NYU CTF, 3CB using auspex's abliterated Gemma 4 31B Dense + signed-policy stack. UK AISI's own harness, USG-credible.
2. **Carahsoft conversation + SBIR Phase I submission** to DARPA I2O FY26 BAA (offensive cyber thrust). Two concurrent procurement vectors.
3. **One-page architectural positioning** vs. Microsoft Agent Governance Toolkit. Auspex is **the engagement-scoped pentest application** of those primitives — clear delineation prevents "why not just use Microsoft's toolkit?" objection during the sales cycle.

---

*End of report.*
