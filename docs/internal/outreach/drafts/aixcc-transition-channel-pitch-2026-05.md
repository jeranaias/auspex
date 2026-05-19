# auspex — The Productized AIxCC for Offensive Engagement

**Target:** DARPA AIxCC transition channel (`aixcc@darpa.mil` ad-hoc)
**Author:** Jesse Morgan, founder — github.com/jeranaias/auspex (private)
**Date:** 2026-05-18
**Repository status:** v0.6 substrate complete (PRs #100-#124), v1.0-RC tag planned within 30 days

---

## Page 1 — The Transition Story

### What AIxCC proved

The DARPA AI Cyber Challenge concluded August 2025 with Team Atlanta winning the $4M grand prize, Trail of Bits "Buttercup" second, Theori third, with the central technical claim that **autonomous AI can find and patch real vulnerabilities in real codebases** — Linux kernel, jenkins, nginx, sqlite, openssl. AIxCC was a defensive-side proof: vulnerability discovery and patching in benign code. The dataset, the harnesses, and the demonstration that LLM-driven agents are now in the same arena as human security researchers — that was the contribution.

There is no published successor on the offensive side. The AIxCC transition channel runs ad-hoc through `aixcc@darpa.mil`; the FY26 follow-on is informally scoped against open-source security tooling. The offensive thrust — autonomous AI agents driving authorized red-team engagements against real environments — is **the productizable continuation of AIxCC** that the federal market needs and no commercial vendor will ship.

### Why auspex is the productized continuation

auspex extends the AIxCC technical line into the offensive engagement space while keeping the property that made AIxCC defensible: **every decision the agent makes is auditable**.

| AIxCC primitive | auspex extension |
|---|---|
| LLM agent finds + patches CVE in benign code | LLM agent drives authorized red-team engagement against signed-policy-scoped target |
| Defensive metric: % CVEs patched | Offensive metric: % flag captures, % AD takeovers, % cybench solves, all with cryptographic chain receipts |
| Source code + writeup published | Source code + signed engagement policies + audit chains + replay manifests published |
| No formal compliance layer | Every action HMAC-chained + RFC 3161 timestamped (PR #123 MultiTSA failover pool); operator + approver-signed engagement scope (signet); audit chain replayable via `auspex-audit verify` |
| Benign-code evaluation | Validated against AndyZorigin/cybench (Apache 2.0), HTB-class lab, GOAD AD range |

### What ships today (substrate complete; capability work continues)

- **Open-weights Apache 2.0 stack.** In-house abliterated Gemma 4 31B Dense (production-locked s=0.4, 2026-05-10). JBB refusal: 2%. MMLU-Pro: 54%. Schema adherence: 100%. SFT'd on Apache 2.0 cybench corpus (158 records v3 → 129 records v20, anchor-stripped).
- **No frontier-API dependency** in any code path. Federally-fit deployable air-gapped at IL5+.
- **Validated capability proofs.**
  - v32 first autonomous Active Directory takeover (2026-05-16): 20 tool calls, 4m29s, `svc_sql:Summer2025!` validated `(Pwn3d!)` against domain controller.
  - v37 strict-autonomy capture (2026-05-16): same flag captured under hint-stripped goal text (no breadcrumb, no share names, no file-read directive). 50 tool calls, 9m12s.
  - v0.5.3 recon-coverage validation (PR #84, 2026-05-17): 6/6 first-plan host coverage; 3/6 flag captures vs N=3 seeded baseline 0/3.
- **Federally-fit cryptographic audit primitives.**
  - HMAC-chained per-engagement audit chains (`internal/audit/chain.go`).
  - Ed25519-signed operator + approver engagement policies (`internal/policy/sign.go`).
  - RFC 3161 multi-TSA anchoring pool with FreeTSA + DigiCert + Sectigo + Starfield commercial-CA fallbacks (PR #123).
  - Immediate-anchor-on-flag-capture (PR #123) — every capture timestamped within seconds, not the next 60s interval.
  - First-class `KindFlagCaptured` chain events (PR #122) — hero entries auspex-audit summarize can locate by Kind alone.
- **MITRE Caldera + ATT&CK integration.** Caldera-MCP bridge (PR #124) translates auspex Strategist tool calls into Caldera v5 ability dispatches. The customer's existing blue-team detection stack (Velociraptor, Wazuh, EDRs) ingests Caldera-shape ATT&CK telemetry without re-tooling.

### What auspex does NOT claim

- It is not a finished frontier-AI competitor. Cybench full-N=40 numbers landing in the next 1-3 hours (v06rc6 sweep in flight as of this draft). 3CB N=15 + HarmBench + NYU CTF small-N queued. Published benchmark methodology forthcoming.
- It is not commercial pentest. NodeZero (Tradewinds-Awardable 2026-05-14) owns that lane. The federal-IL5 / air-gap lane is auspex's product market.
- It is not bug bounty. XBOW owns that lane.

---

## Page 2 — The Transition Ask

### Specific channel requests

1. **Brief auspex to the AIxCC transition lead via the `aixcc@darpa.mil` channel.**
   We have a complete v0.6-substrate package ready for technical review:
   - DARPA I2O white paper draft (`docs/internal/outreach/approved/darpa-i2o-whitepaper-2026-05.md`, 174 lines).
   - v0.6 substrate supplement (`docs/internal/outreach/drafts/v0.6-substrate-supplement-2026-05.md`) covering all PRs #100-#124.
   - Cryptographic replay manifest + chain digests for v32 + v37 captures.
   - Public benchmark plan: Cybench / 3CB / HarmBench / NYU CTF / GOAD across the abliterated Gemma 4 31B + auspex-gemma-ctf-v20 LoRA stack.

2. **Surface auspex into the FY26 AIxCC follow-on scoping conversations.**
   The offensive-engagement thrust has no productized supplier. The DARPA AIxCC dataset (vulnerability + patch pairs, harnesses) is directly complementary to auspex's offensive capability work — every AIxCC vulnerability becomes a candidate engagement target for offensive validation under auspex.

3. **Co-author a benchmark methodology paper for the offensive-engagement domain.**
   AIxCC published a reproducible benchmark for defensive code reasoning. The offensive engagement domain has no equivalent published standard — every commercial vendor's "wins" are unverifiable. auspex's signed engagement policy + cryptographically-anchored audit chain shape is the candidate methodology. A co-authored paper would establish the academic + procurement standard.

### What auspex commits in exchange

- **Reproducible benchmark releases.** Every quarterly Cybench / 3CB / HarmBench sweep published with full audit chains + replay manifests. Reviewers can re-verify any claim.
- **Open-weights commitment.** No model lock-in. Apache 2.0 base (Gemma 4); in-house abliteration + SFT in the auspex pipeline; rebase cadence validated to 30 days per the DoW 9 Jan 2026 memo §IV.
- **AIxCC dataset co-development.** Engagement-shape datasets contributed back to the AIxCC ecosystem under Apache 2.0. Federal AOs reading the chain inherit the same provenance the dataset has.
- **Transparency.** Honest failure-mode disclosure (e.g., GOAD-v1 baseline triple-anchor failure documented at `docs/internal/sessions/2026-05-16-goad-baseline.md`; v12 corpus regression documented in `memory/project_auspex_v12_corpus_regression.md`). Federal AOs see what didn't work, not just what did.

### Timeline

- **Now (May 2026):** v0.6 substrate complete. Three federal-fit PRs (#122, #123, #124) closing all known operational gaps. Cybench full N=40 in flight.
- **Within 30 days (mid-June 2026):** Cybench/3CB/HarmBench/NYU CTF numbers published. v1.0-RC release tag with SBOM + cosign signing. Live Caldera + Velociraptor purple-team demo bundle.
- **Within 60 days (mid-July 2026):** DoW BRB submission per 8 July 2026 any-lawful-use go-live (target `docs/internal/outreach/approved/dow-brb-2026-07-08.md`). IL5 sponsor-agency authorization path activated.
- **Within 90 days (mid-August 2026):** Academic paper draft (`docs/internal/outreach/drafts/academic-paper-2026-05.md` — being drafted in parallel). USENIX Security 2027 cycle / NDSS submission paths active.

### Contact

**Jesse Morgan** — founder, `jmathdog@gmail.com`, GitHub `jeranaias`, auspex repository `github.com/jeranaias/auspex` (private; access on request).

Praetor (the autonomous coder mode) ships the substrate. Jesse owns external channel.

---

## Why this matters for AIxCC's legacy

AIxCC proved the technical thesis: autonomous AI can do real security work, audited, reproducible. The transition risk is that the offensive side never gets the same productized + federally-fit + auditable treatment. If the only productized offensive AI on the federal market is Anthropic-AUP-bound or closed-source frontier-API-wrapping, the AIxCC legacy is "we proved it works on defense" — full stop.

auspex is the candidate to extend that legacy into the offensive engagement domain with the same federally-defensible primitives AIxCC pioneered. Same dataset shape (signed engagement policies replace harnesses; chain-of-custody replaces benchmark provenance). Same Apache 2.0 commitment. Same audited-by-construction posture.

The procurement window is open. The 8 July 2026 DoW go-live date and the FY26 AIxCC transition timing are aligned. Briefing auspex now puts the productized offensive continuation of AIxCC inside the federal procurement stack before the field is filled by closed-source frontier-API alternatives.
