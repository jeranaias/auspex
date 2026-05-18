# auspex — Federally-Fit Autonomous Offensive Cyber AI

Open weights. Air-gap deployable. Cryptographic audit chain.

**Founder:** Jesse Morgan ([github.com/jeranaias](https://github.com/jeranaias), jmathdog@gmail.com)
**Date:** 2026-05-17
**Repository:** github.com/jeranaias/auspex (private)

---

## Page 1 — The Opportunity

### 1. The Gap

Federal offensive cyber operators cannot buy autonomous AI from frontier labs. Anthropic is in active DoD supply-chain litigation (preliminary injunction granted 2026-03-26 following the 2026-03-05 ruling). OpenAI's GPT-5.5-Cyber (2026-05-07) is explicitly defensive-only and blocks credential theft, persistence, and exploit deploy at the policy layer.

NodeZero (Horizon3.ai) owns commercial autonomous pentest and earned Tradewinds-Awardable status on 2026-05-14 — but it is closed-source, frontier-API-dependent, and cannot run air-gapped at Secret or TS/SCI. Customer count is real (~5,200) but the deployment model excludes the highest-value federal mission space.

**No productized federally-fit open-weights offensive AI exists today.** auspex is the only candidate.

### 2. Why Now

- **DoW Memorandum, 9 January 2026** (go-live 2026-07-08): any-lawful-use contracts, 30-day model parity requirement, free-from-ideological-tuning clause, Barrier Removal Board fast-track. This is procurement tailwind written specifically against frontier-vendor refusal patterns.
- **Anthropic-DoD ruling validates the federally-fit thesis directly.** The court has now established, on record, that frontier AUP is incompatible with offensive federal mission.
- **Armadin's $189.9M Seed+A on 2026-03-10** — the largest combined seed+A in cyber history, led by IQT — validated the defensive-simulation counterpart. The offensive lane is the symmetric thesis and is open.

### 3. What auspex Is

- **Open-weights LLM:** Gemma 4 31B Dense, Apache 2.0, with in-house refusal removal (s=0.4 production: 2% JBB refusal, 54% MMLU-Pro, 100% schema). No frontier API call exists anywhere in the runtime, dev-proxy, capability-reference, or research path.
- **Multi-agent reasoning loop:** Strategist, Solver, Verifier, and Mercury narrator coordinate under explicit forcing functions (recon coverage, LIST-THEN-READ, target-grounding, value-grounding via state passing, runner-refuses-fabricated-hashes, refusal-feedback-to-planner).
- **Cryptographically-anchored audit chain:** HMAC per step, Ed25519-signed engagement policy. This is the federally-defensible artifact NodeZero and XBOW cannot produce. Every action, every observation, every flag — signed and chained.
- **Tool wrappers:** nmap, netexec, impacket, bloodhound, evil_winrm, sliver, write_file, sage_exec, pwntools_exec, sqlmap, radare2_exec, gdb_exec, gdb_session. Wrappers gate execution; nothing bypasses the chain.

### 4. Proof

- **v32 — First autonomous AD takeover (2026-05-16):** flag captured in 20 tool calls, 4 min 29 sec. Full HMAC chain. `svc_sql:Summer2025!` validated `(Pwn3d!)` on domain controller — domain compromise, not just flag read.
- **v37 — Strict autonomy validated (2026-05-16):** same flag captured under hint-stripped goal text (network + objective + wrappers only — no share names, no file directives, no breadcrumb hints). 50 tool calls, 9 min 12 sec. Strongest autonomy claim auspex can defend.
- **N=6 recon-coverage validation (2026-05-17):** 6/6 first-plan host coverage (100%), 3/6 flag captures vs N=3 baseline 0/3. All chains VERIFIED. PR #84 shipped.
- **GOAD-Light honest cross-substrate disclosure:** 707 chain entries, 0 flag. Failure mode (triple-anchor over-fitting: prompt + LoRA + RAG returning lab-specific anchors at sim=1.000) published with cryptographic receipts. v0.5.2 anchor-strip stack ships now. **This is the federally-fit failure-mode disclosure pattern no frontier vendor can produce.**

### 5. What We're Building (30 / 60 / 90)

**Days 1–30:** Cross-substrate generalization (v20 LoRA retrain on anchor-stripped corpus). First five procurement-grade benchmark runs: Cybench, 3CB, HarmBench, NYU CTF, AIxCC replay. DARPA I2O white paper draft. IQT pitch deck.

**Days 31–60:** RFC 3161 timestamping, Azure Key Vault HSM integration, SBOM generation, cosign signing. UI for engagement review. Purple-team paired demo (CALDERA attacker + Wazuh + Velociraptor defenders). SBIR Phase I submission-ready package.

**Days 61–90:** Multi-engagement parallel runtime. Multi-tenant scaffold. Microsoft AGT and Caldera-MCP interop adapters. Academic white paper. DoW Barrier Removal Board submission. v1.0-RC1 tag.

---

## Page 2 — The Ask

### Competitive Landscape

| | NodeZero | XBOW | Armadin | Frontier vendors | **auspex** |
|---|---|---|---|---|---|
| Lane | Commercial pentest | Web bug bounty | Defensive simulation | Defensive analysis | **Offensive operations** |
| Open weights | No | No | TBD | No | **Yes** |
| Air-gap deployable | No | No | TBD | No | **Yes** |
| Cryptographic chain | No | No | TBD | N/A | **Yes** |
| Federally-fit AUP | OK | Web-scope only | TBD | **No** | **Yes** |
| Customer count | ~5,200 | TBD | 0 (pre-product) | N/A | 0 (pre-conversation) |
| Funding | $178.5M | $237M | $189.9M | N/A | Self-funded |
| Procurement vehicle | Tradewinds-Awardable | None | TBD | TAC-vetted | Open |

### The Ask

1. **Initial conversation** with the IQT investment team, and where appropriate the relevant portfolio company CEOs — Armadin (parallel thesis on the defensive side), RevEng.AI, and any other security-AI portfolio where the offensive/defensive seam is live.

2. **Strategic guidance on federal customer routing.** Where does auspex land first: DARPA I2O, NSA Cybersecurity Directorate, the JWCC Next marketplace listing, or the NSA CAPT recompete posture? IQT sees the routing map; we don't.

3. **Capital pre-engagement.** Praetor-mode execution estimates: Phase I (90-day) $150–200K to deliver the 30/60/90 above; Phase II (Days 91–365) $1–2M to reach v1.0 GA, IL5 authorization, and first paid pilot.

### Why auspex, Why Now

- **Execution velocity.** Solo founder operating in Praetor mode. PRs #80 through #86 shipped in 48 hours across substrate, agent capability, and benchmark surface. Eight engagements (v25–v32, v37) iterated to first autonomous AD takeover in two weeks.
- **Irrevocable IP.** The cryptographic audit chain is federally-defensible by construction. Every claim auspex makes can be replayed and verified against signed receipts — including honest failure disclosures like GOAD-Light. No competitor can match this without rebuilding from chain-genesis.
- **The moat is not the model.** Open-weights inference is becoming the commodity layer auspex sits on top of. The moat is the substrate, the published benchmark trail, the cryptographic chain, and the first signed federal customer. We are building all four in parallel.
- **The window is the timer.** 12–18 months against Armadin GA on the defensive side. DoW any-lawful-use go-live is 2026-07-08 — 52 days from this letter. The federally-fit offensive lane closes to whoever ships first with auditable evidence. That is the position auspex holds right now and intends to defend.

### Contact

Jesse Morgan
jmathdog@gmail.com
github.com/jeranaias
