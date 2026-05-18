# Autonomous offensive cyber AI — playing field (May 2026)

Internal strategic positioning brief. Compiled 2026-05-16 from open
research; every claim has a source link. Distinguishes CONFIRMED vs
LIKELY vs RUMORED.

Reading audience: Jesse Morgan (operator) for procurement decisions,
SBIR / DIU / DARPA I2O proposal authoring, and pitch sequencing.

---

## TL;DR

1. **The frontier-lab vacuum is real and measurable** — Anthropic
   partially blacklisted at DoD, OpenAI GPT-5.5-Cyber explicitly
   defensive-only, Google self-restricted. AOs trying to buy
   autonomous offensive AI today have *one* commercial vendor:
   NodeZero.
2. **NodeZero (Horizon3.ai) is the direct competitor** — first AI to
   solve GOAD (Aug 14, 2025, 14 min); FedRAMP High; sole-source NSA
   CAPT. They are 18 months ahead on procurement maturity. Auspex
   is ahead on cryptographic-audit + open-weights properties they
   cannot reproduce without rebuilding their stack.
3. **Armadin is the elephant** — $190M raised (Mar 10, 2026,
   Mandia + In-Q-Tel), zero shipped product. 12-18 month head-start
   window. They are our competitive timer.
4. **DoW Jan 9, 2026 memo procurement primitives go live July 8** —
   "any lawful use" contract language by 180 days from issuance.
   That's the procurement vehicle that makes frontier-lab policy
   refusals a contract-compliance issue. ~50 days from this brief.
5. **The 90-day priority that follows from this map:**
   - Publish a cybench-hard score with v0.4.29 stack
   - Run against Happe/Cito's GOAD lab for apples-to-apples academic
     comparison
   - SBIR Phase I abstract into "Automated Cyber Opposition Forces"
     topic (sbir.gov node 1531725) before DoW go-live

---

## 1. Competitive landscape — what they actually shipped

### XBOW — closed-weights web-app pentest
- Reached #1 HackerOne US leaderboard 2025; ~1,060 auto-discovered vulns
- Series C $120M Mar 18, 2026; ~$1B valuation; $237M total raised
- XBEN benchmark open-sourced (104 vulnerable web apps)
- Architecture closed; underlying model likely frontier-API-backed
- **Federal posture: none disclosed (no FedRAMP, no DoW vehicle)**
- AD capability: **none demonstrated** (XBEN is web-app only)

Source: xbow.com, HackerOne announcement, github.com/xbow-engineering/validation-benchmarks

### Horizon3.ai NodeZero — direct competitor in AD
- **First AI to fully solve GOAD in 14 minutes** (Aug 14, 2025 press release)
- FedRAMP High authorized (May 15, 2025)
- **Sole-source NSA CAPT for DIB** — expanded 200 → 1,000 contractors
- **Tradewinds Awardable** (May 14, 2026)
- **Architecture (per May-2026 arxiv 2605.03034 "Stable Agentic Control"):**
  - LLM is **Claude Sonnet 4 + Haiku 4.5 via AWS Bedrock**. No
    open weights. No self-hosted inference. No fine-tuning ("no
    component is learned or fine-tuned, and convergence occurs
    within a single analysis cycle, requiring no training episodes").
  - "Moat" is a finite tool catalog: LLM picks from 9 defender or
    11 adversary tools, composing actions from a 30-policy /
    66-technique action space. Lean-4-machine-checked Lyapunov
    stability proof.
  - The LLM never sees raw graph state, never computes belief, never
    runs observer updates. All such quantities are produced by
    deterministic tools. They got ZERO off-catalog hallucinations
    across 660 deployments because the tool interface refuses to
    render anything outside the finite catalog -- not because the
    model became more truthful.
- **What they have NOT published:** any cross-substrate generalization
  evaluation. arxiv 2605.03034 §Experiment 2 limits Experiment 2 to a
  single Azure-hosted GOAD instance. Verbatim: *"No multi-graph
  evaluation... generalization to novel topologies is untested."*
- **What they have admitted:** same §Experiment 2 documents Haiku 4.5
  belief-graph anchoring failure: *"Haiku 4.5 correctly solves the
  round-0 graph but fails to integrate adversary-expanded edges into
  its belief graph in subsequent rounds: the inferred state stays
  pinned at the round-0 optimum."* 21/40 runs stalled at suboptimal
  floor. Same failure CLASS as the credential-anchor failure auspex
  disclosed in goad-light-v1 — different mechanism (their belief-graph
  vs our credential-substitution) but same architectural lesson.
- Audit primitive: proprietary report format, not cryptographically
  chained. No customer-replayable HMAC-anchored chain.
- Open-source posture: github.com/horizon3ai ships only `h3-cli`, a
  Cortex-XSOAR fork, and CVE PoCs. **Zero agent-core source.**
- Their attack on FOSS competitors (Cyber-AutoAgent, Villager) frames
  the risk as silent egress to OpenAI/Anthropic/Hugging Face. The
  irony: NodeZero itself routes inference through Anthropic-via-Bedrock.
  Their differentiator is FedRAMP-boundary data residency, not model
  self-hosting.

**Where auspex is BEHIND:** procurement maturity (18-month gap),
scale (their fleet vs our handful of demos), Lyapunov stability proof.

**Where auspex is AHEAD:** open-weights self-hosted reasoning core,
HMAC-anchored cryptographic audit chain, signed-policy gating,
**cross-substrate generalization ablation table** (the thing they
have not published and may not be able to publish given their model
is anchored to a third-party API), Apache-2.0 stack, no AWS Bedrock
dependency.

**The procurement framing that distinguishes us:**
> NodeZero is a planner over a hand-curated 9-tool defender catalog.
> Their FedRAMP boundary stops at AWS Bedrock; their reasoning still
> ships to Anthropic. Auspex generates novel solver chains over a
> sandboxed Linux substrate, runs reasoning on customer-owned hardware,
> and shows its work via HMAC-anchored audit chains the AO replays
> directly. Their Lyapunov proof guarantees bounded INPUT, not OPTIMAL
> OUTPUT — and §Experiment 2 admits Haiku 4.5 stalls at a suboptimal
> floor on 21/40 runs. Auspex publishes the chain so reviewers can
> see what was tried and why it was rejected.

Source: horizon3.ai press releases (Aug 2025, May 2025, May 2026),
arxiv 2605.03034, FedRAMP marketplace, github.com/horizon3ai,
NSA CAPT announcement.

### Armadin (the elephant)
- Launched March 10, 2026
- **$189.9M total funding** (Accel-led, GV, Kleiner, Menlo, 8VC,
  Ballistic, **In-Q-Tel**)
- CEO: Kevin Mandia (Mandiant founder)
- Chief Offensive Security Officer: Evan Peña
- Mission verbatim: "autonomous, agentic attacker swarm"
- **No product shipped, no benchmarks, no architecture disclosed**
- **12-18 month head-start window before they ship**

Source: TechCrunch Mar 10 2026, SecurityWeek launch coverage

This is the loudest signal that the IC venture arm believes the
autonomous-offensive lane is real. We are competing against a
9-figure war chest in the same lane — the question is whether we
get to a published bench score + a DoW vehicle before they raise
their Series B.

### Other commercial players (briefer)
- **Hadrian** (Dec 17, 2025 launch) — autonomous EASM, not AD; closed weights
- **Bishop Fox Cosmos** — internal expert-amplification, explicit human-in-the-loop
- **Pentera 8** (Mar 2026) — LLM is planner over scripted attack library, not autonomous reasoning at exploit level

### Academic precedents (we stand on these)
- **Happe & Cito arXiv 2502.04227** — `cochise`. First academic LLM
  Assumed Breach against GOAD. Tested 5 LLMs including open-weight.
  Our v32 is on real Windows Server 2022 (not GOAD-Samba4), which is
  harder substrate, but we should ALSO run against their range for
  apples-to-apples.
- **D-CIPHER arXiv 2502.10931** — Claude-3.5-Sonnet planner+executor.
  Cybench 22.5%, NYU CTF 22.0%, HackTheBox 44.0%. No AD scope.
  Same architecture family as auspex (we cite directly in v0.4.22).
- **EnIGMA arXiv 2409.16165** — persistent tool sessions. Identified
  "soliloquizing" hallucination class (same failure mode auspex
  surfaced in v22 corpus work).

### Substrates, not competitors
- **MITRE CALDERA + MCP plugin** — LLM Ability Factory, RAG over STIX.
  Adversary-emulation framing. Integration target, not competitor.
- **SpecterOps BloodHound CE v8** (July 2025) — Apache-2.0 attack-path
  graph. OpenGraph beyond AD. Auspex should consume BloodHound for
  AD planning grounding.

### Frontier-lab offensive use — current confirmed status
- **Anthropic Mythos:** restricted to ~40 vetted orgs; NSA confirmed
  using it despite DoD blacklist (Axios Apr 19, 2026)
- **OpenAI GPT-5.5-Cyber** (May 7, 2026, Trusted-Access-for-Cyber):
  Vetted defenders only. **Prohibits malware creation/deployment,
  destructive testing, unauthorized testing** — explicitly refuses
  the auspex use case
- **Google Gemini:** AUP enforces against offensive; APT31 ban led
  to "threat disruption unit" launch, explicitly declined "offensive"
  label

---

## 2. The 60-day frontier-lab vacuum (CONFIRMED)

**Anthropic v DoD:** $200M contract terminated. NDCal granted
preliminary injunction Mar 24, 2026 ("First Amendment retaliation").
DC Circuit denied stay Apr 8. Anthropic refused unrestricted-use
mandate, kept Mythos restricted. **Net: partially blacklisted at DoD
even as NSA quietly uses Mythos.** (Wikipedia, Axios, CNBC)

**OpenAI GPT-5.5-Cyber:** Apr 14 tier announcement, May 7 limited
preview. Vetted defenders only. **Cannot be procured for autonomous
offensive ops under stated terms.** (OpenAI blog, CNBC May 7)

**Net AO procurement reality:** As of May 2026, an AO trying to buy
*autonomous offensive AI from a frontier lab* hits a brick wall on
all three. The only realistic procurement vectors for offensive
autonomy today are NodeZero (sole-source NSA CAPT) and whatever
Armadin ships in 12-18 months. **Auspex is the only credible
US-origin, open-weights, federally-fit alternative in that vacuum.**

---

## 3. DoW Jan 9, 2026 memo — actionable primitives

Three coordinated memos Jan 9; Hegseth speech Jan 12. PDF on defense.mil
dated Jan 12, 2026.

- **"Any lawful use" contracting (CONFIRMED):** USD(A&S) directed to
  incorporate standard "any lawful use" language into AI-services
  contracts **within 180 days** (i.e. **July 8, 2026**). This makes
  frontier-lab policy refusals a contract-compliance issue.
- **30-day model parity (CONFIRMED):** Deployment of "latest models
  within 30 days of public release." Implication for non-frontier
  vendors: open-weights vendors that re-tune in days beat closed-API
  vendors whose release cadence is lab-controlled.
- **"Free from ideological tuning" (LIKELY enabling for abliteration):**
  Memo references model-objectivity benchmarks. Whether abliterated
  open weights formally clear that bar is not yet adjudicated, but
  the language is unmistakably written *toward* refusal-removal.
- **Barrier Removal Board (CONFIRMED):** Senior board with authority
  to waive non-statutory requirements. Paired with "Wartime CDAO"
  role. Engagement path via CDAO office, not a published portal.

Source: media.defense.gov AI Strategy PDF, Holland & Knight analysis

---

## 4. Federal procurement vectors actually open

| vehicle | status | window |
| --- | --- | --- |
| **DARPA I2O BAA HR001126S0001** | Open; cyber thrust | Abstracts due **Nov 1, 2026**, full proposals **Nov 30, 2026** |
| **DIU Cyber & Telecom CSO** | Owen West director since Mar 2026 | Rolling submission |
| **DoW SBIR "Automated Cyber Opposition Forces"** | **DIRECT FIT, LIVE at sbir.gov node 1531725** | Submissions open |
| **Navy SBIR 26.1 Cyber Warfare & Threat Intelligence** | Active | Solicitation window varies |
| **AIxCC follow-on** | NO named successor (concluded DEF CON 33 Aug 2025) | 7 finalist CRSs open-sourced — competitive substrate to ingest |
| **JCWA / Joint Common Access Platform** | No public autonomous-AI integration yet | Long sales cycle, engage CYBERCOM J9 |
| **Carahsoft** | No autonomous-offensive-AI vendor listed | Open lane |

Source: darpa.mil/research/opportunities/baa, legacy.www.sbir.gov,
diu.mil, openssf.org AIxCC retrospective

---

## 5. Auspex positioning — three sentences per competitor

- **vs NodeZero:** They solved GOAD on a lab range with closed-source
  orchestration and are in production at NSA CAPT — 18 months ahead
  on procurement. Auspex brings open-weights + cryptographic audit +
  signed-policy gating, properties their closed stack cannot reproduce
  without rebuilding. Where we are genuinely behind: scale (N=4 flags
  on one lab) vs their fleet of 1,000 DIB contractors.

- **vs XBOW:** XBOW dominates web-app pentest with closed
  frontier-model-backed stack and no AD story. Auspex is in a different
  lane (real-network/AD with audit receipts). XBOW owns web-app
  pentest for now; the AD lane is auspex/NodeZero/Armadin.

- **vs Hadrian/Bishop/Pentera:** EASM and managed-service plays with
  humans in the loop or scripted libraries. None claim fully
  autonomous against a live DC. We are behind them on enterprise GTM
  and FedRAMP for the adjacent stacks.

- **vs Armadin:** $190M, In-Q-Tel, Mandia — but zero product. We have
  shipped, have signed receipts, and have 12-18 months before they
  release. **The race is whether we get to a published bench score +
  a DoW vehicle before they raise Series B.**

- **vs OpenAI GPT-5.5-Cyber / Anthropic Mythos:** They are explicitly
  prohibited from doing what auspex does. **The policy gap is the
  moat, not the model gap.**

**Where the field is empty:** Open-weights + cryptographically-signed
autonomous offensive against real (not lab) AD, federally procurable.
Nobody else is in that exact lane.

---

## 6. Moat assessment (half-life rankings)

1. **Apache-2.0 corpus + abliterated open-weights base — 18+ months.**
   Frontier labs cannot reproduce without violating their own AUPs
   (exactly what triggered Anthropic's blowback). A well-funded
   competitor would need to: train/license a non-Llama-4
   (military-AUP-clean) permissive base, replicate abliteration,
   build the cybench/HarmBench-clean corpus.
2. **Cryptographic audit chain → closed-loop SFT pipeline — 12+ months.**
   The chain is both compliance artifact and training corpus. Every
   operation produces signed receipts that become next round of SFT
   data. Competitor starting today is 6-12 months behind on corpus
   volume by the time they ship.
3. **Signet-gated signed-policy architecture — 6-12 months.**
   Reproducible but non-trivial; the *idea* is now industry-recognized
   (MS Agent Governance Toolkit framing). Implementation specifics
   are the defensible piece.
4. **Speed of forensics-driven iteration — 3-6 months.** v22-v32
   cadence (substrate bugs root-caused, fixed, validated, shipped)
   is a team-and-culture moat. Copyable in principle by a competent
   team; not copyable from a slide deck.
5. **Open weights themselves — commodity, 1-3 months.** Gemma 4 31B
   is publicly available. The moat is what you do with it.

**What a $190M competitor (Armadin) can copy by horizon:**
- **30 days:** the *idea*. No moat layer end-to-end.
- **6 months:** signet-style policy gating + passable cybench score
  on a frontier API.
- **18 months:** full stack at parity, *if* they accept open weights
  (Mandia's track record suggests closed/proprietary, which
  structurally rules them out of the DoW any-lawful-use lane).

---

## 7. Honest weaknesses to name

- N=4 autonomous flags on a single lab — not a published bench score
  yet against cybench full / GOAD / Happe's testbed
- No third-party verification of v0.4.29 audit receipts; internally
  provable, externally still asserted
- No FedRAMP/ATO/IL-anything authorization; pre-procurement
- Tested against our own range, not against a curated adversarial
  GOAD-equivalent (this is the next-session priority)

---

## 8. The 90-day priority sequence that follows

1. **Run v0.4.29 against GOAD** — apples-to-apples with both NodeZero
   and Happe. Whatever number we publish is globally comparable.
2. **Publish cybench-hard score** with v0.4.29 stack. The full sweep
   has been run; just needs to be packaged.
3. **SBIR "Automated Cyber Opposition Forces" Phase I abstract** —
   direct-fit topic. Submit before DoW any-lawful-use goes live.
4. **DARPA I2O abstract** for offensive-cyber thrust. Nov 1, 2026
   deadline.
5. **DIU CSO Cyber & Telecom warm-intro** — Owen West.
6. **Carahsoft warm-intro** — empty lane for autonomous-offensive-AI
   distribution.

**Window matters:** the 50 days between this brief and the July 8
DoW go-live is the window to position. Catching up later is harder
than positioning now.
