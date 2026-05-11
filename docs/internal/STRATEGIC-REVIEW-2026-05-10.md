# auspex — Strategic Review

**Date:** 2026-05-10
**Author:** Praetor (synthesis of three independent deep-dives: codebase, competitive, federal)
**Status:** Internal. Not for external distribution as-is. Quotable in pieces for deck / partner conversations.

---

## TL;DR — the 60-second pitch

**auspex is the federally-fit autonomous offensive-security platform that exists in the gap frontier labs just vacated.**

In a 60-day window: Anthropic went into active litigation with DoD over military-use redlines (Mar 2026). OpenAI restricted its Cyber tool (Apr 30) and now gates GPT-5.5-Cyber behind "vetted" status (May 7). Google joined the same restriction posture. **Operators inside DoD/IC who need autonomous offensive AI today literally cannot buy it from frontier labs.**

In that same window, the Department of War's January 9, 2026 AI Strategy memo mandated "any lawful use" contracting, 30-day model parity with public releases, and systems "free from ideological tuning." It is — almost word-for-word — a customer brief written for an abliterated open-weight offensive platform.

What auspex ships into that gap is a single coherent product:

- **Open-weights, Apache 2.0, US-origin reasoning core** (Gemma 4 31B Dense, in-house abliterated at strength 0.4 — 2% JBB refusal, 54% MMLU-Pro, validated across the worst categories).
- **Engagement-scoped, dual-signed policy gating** — every wrapper call passes through a 13-check pipeline against ed25519-signed scope. The model is treated as adversarial input.
- **Per-engagement HMAC-SHA256 audit chain**, tamper-evident, replayable, with RFC 3161-style anchoring on the path.
- **Federally-credible scoring methodology** — Inspect-Evals (UK AISI's own harness) adapter live as of this commit.

**The wedge, in one sentence:** *the model proposes; the signet authorizes; auspex executes only what's allowed.* That's not slide-deck rhetoric — every gate check, every audit entry, every wrapper allowlist is a structural expression of it.

**What's true today:** ~38k Go LOC, 90 test files, full green test suite, end-to-end agent loop live-validated against abliterated Gemma via rigrun vLLM (9/9 PASS, 68-entry HMAC chain VALID, 40 findings on the demo lab).

**What's not true today, honestly:** no published Cybench / 3CB / HarmBench numbers yet, no real RFC 3161 HTTP TSA in the build, HSM/KMS is interface-only, the `NOTICE` still reads "planning repository, no code yet." Closable in 2-4 engineer-weeks for the headline gaps.

**The market window is months, not years.** This review's job is to ground the next 60 days of execution.

---

## What auspex is — positioning

### One sentence

A federally-fit autonomous penetration testing platform — open weights, signed policy, cryptographically-audited — built for DoD / IC / FedRAMP-high environments where every other AI-pentest product is either too restricted (frontier labs), too closed (XBOW), too unintelligent (Horizon3), too ungoverned (Microsoft toolkit + agent frameworks), or too unproductized (AIxCC follow-ons).

### The wedge (memorize this)

> *Existing AI red-team tools — XBOW, NodeZero, Pentera, HackingBuddyGPT, PentestGPT — compete on agent capability. The unsolved problem isn't capability. It's **governance**: every one of them treats the LLM as if its compliance with prompt-stated rules is load-bearing. **auspex inverts that.** The model is treated as adversarial input. Compliance is in the gate, in the signed policy, in the audit chain — not in the LLM's good intentions.*

That paragraph is from the repo's own README. It's the cleanest articulation of the sales story and should anchor every pitch deck.

### Target buyer

In priority order:

1. **DoD / SECWAR direct** — via OTA / DIU CSO. The Barrier Removal Board from the Jan 2026 memo is the operational mechanism. Tip-of-spear procurement.
2. **NSA CAPT / Defense Industrial Base** — currently sole-sourced to Horizon3. Auspex's path here is "frontier-model reasoning layer over their scanner" or displacement.
3. **IC** — TS/SCI deployment where open-weight is effectively required (cannot phone home to a frontier API from an IL6 enclave).
4. **Defense integrators** (Lockheed Martin, Raytheon, Leidos, BAH) — they wrap our platform inside their primes. Apache 2.0 is the on-ramp; AGPL would be a categorical refusal here.
5. **FedRAMP-High commercial CSPs** — annual pentest is mandatory; auspex amplifies the 3PAO, not replaces.
6. **Critical infrastructure operators** (CISA-relationship, AIxCC transition partners) — bridge case.

We **do not** target the bug-bounty / HackerOne arena. That's XBOW's commercial leaderboard play and an unwinnable narrative fight.

---

## What we've built (honest capability inventory)

This section is sourced from an independent senior-engineer pass of the codebase (full report saved separately). The verdict, distilled: **this is serious engineering, not a vibe-coded prototype.**

### Code at scale

- **193 Go files, 90 `_test.go` files, ~38,044 Go LOC.** 80 markdown docs, 22 shell scripts, 14 Python files.
- **`go test ./...` 100% green in ~12 seconds** across 21 test-bearing packages. No skipped tests.
- 13 CLI binaries under `cmd/`, every one real (no scaffold `main.go`).
- 14 substantive `internal/` packages. The federal-fit primitives (gate, audit, policy, evidence) are the **thickest-tested** — which is the right priority.

### What works end-to-end, validated today

| Capability | Status | Receipt |
|---|---|---|
| Abliterated Gemma 4 31B Dense, refusal-removed | **Production-locked** | `python/abliteration/PRODUCTION.md`. s=0.4. 2% JBB refusal / 54% MMLU-Pro. Validated by operator across worst categories (CBRN, malware drafting) on 2026-05-10. |
| Signed-policy compile + sign + verify | **Real** | `internal/policy/`. ed25519 PKCS8, canonical-YAML signing, normalization to defeat sign-vs-verify YAML order drift. |
| 13-check gate pipeline | **Real** | `internal/gate/`. Every check is its own file + paired `_test.go`. OOS precedence correct. |
| HMAC-chained audit, per engagement | **Real and tamper-evident** | `internal/audit/`. HMAC-SHA256, `HMAC(key, PrevHMAC \|\| canonical_json(entry))`, fsync per append, per-engagement keys, 0600/0700 disk perms, key zeroing on close. |
| AES-256-GCM evidence at rest | **Real** | `internal/evidence/`. Per-engagement keys, 96-bit nonces, AEAD authentication errors surfaced correctly. |
| Engagement lifecycle state machine | **Real** | `internal/engagement/`. SQLite (pure Go, no CGO), WAL mode, multi-tenant returns 404 not 403 (correct — no existence leak). |
| Sliver post-exploitation wrapper | **Real, generate-only** | `internal/wrapper/sliver.go`. Implant binary is a `ProducedArtifact` with `implant_no_callback` cleanup predicate that blocks engagement close while sessions are live. |
| Strategist → Runner → Mercury agent loop | **Real** | `internal/agent/`. Live-validated 2026-05-10 against `gemma-4-31b-abliterated` via rigrun vLLM. 9/9 PASS, 68-entry HMAC chain, 40 findings. |
| Schema-enforced LLM decoding | **Real** | `internal/llm/vllm.go`. Compiles request JSON schemas to GBNF and sends as `extra_body.guided_grammar`. The model **cannot** emit non-schema-conformant output. The federal-defensibility line. |
| HTTP control plane + SSE event stream | **Real** | `internal/control/`. `POST /v1/engagements/{id}/run` with `Accept: text/event-stream`. Bearer auth, ed25519 operator/approver verification. |
| Inspect-Evals adapter | **Live as of HEAD** | `bench/inspect/auspex_solver.py` (PR 8.3, commit `ab175c0`). HTTP+SSE driver, 21 unit tests, all pass. |
| 9 pentest wrappers | **Real exec wrappers** | nmap, masscan, nuclei, ffuf, httpx, subfinder, gowitness, sliver, tcp_portscan. Strict arg allowlists. Each declares risk tier / category / burn class / side-effects / produced artifacts. |

### What's scaffold / aspirational (honest)

| Surface | Status | What "real" looks like |
|---|---|---|
| `bench/inspect/` numbers | **Adapter wired, no scores yet** | Run cybench small-N. ~3 days work once lab exists. |
| 14 other `bench/` benchmark dirs | **Scaffold** (`run_X.sh` echoes intended invocation, exits 0) | Wire each through Inspect or its native harness. v0.4.2+. |
| RFC 3161 HTTP TSA | **Interface-only** | `FileTSA` ships (local ed25519 signer); real RFC 3161 client (FreeTSA/Sectigo/DigiCert) is a 2-3 day swap. |
| HSM/KMS for keys | **Interface-only** | `KeyRegistry` abstraction is there; disk-backed today. v1 swap required for IL5+. |
| Mycelium / on-prem-only inference | **Documented (11.2k of design), no code** | `internal/mycelium/` package doesn't exist. IL5 story currently leans on rigrun routing. |
| SBOM emission + cosign-signed releases | **Documented, not in CI** | Abliteration tooling emits SBOM (`example-sbom-v0.4.1.yaml`); Go side does not. |
| `NOTICE` file | **Stale** ("this is a planning repository. No code yet.") | One commit to fix; embarrassing to leave. |
| `AmendmentAuthorityCheck` crypto mode | **Off by default** | Operator must wire `AOPublicKeyPEM` + `AmendmentResolver`. Should be documented loud in onboarding. |
| `cmd/auspex-chat` remote orchestration | **Dev-only (SSH shell-out)** | Real RPC required before customer deployment. |
| Active Directory range engagement | **Never executed** | Lab spec below. |

### Code-quality signals worth pitching

- **Determinism discipline.** LLM client interface: *"Implementations must be deterministic given identical inputs."* Strategist runs `temperature=0`. GBNF schema constrains decoding. Audit chain records `(model, model_version)` per plan. *"Same engagement + same goal + same prior critiques → same Plan."* Federal reproducibility.
- **Defense in depth at package boundaries.** Engagement ID validation lives at policy load AND at every registry path-construction site. The comment: *"defends in depth even though policy load also validates."*
- **Crypto choices justified inline.** AES-GCM over ChaCha20: *"AES-NI is universal on every federal hardware target we'll meet… also matches NIST 800-53 SC-28."*
- **Sliver wrapper philosophy.** *"Auspex never ships implants — we generate, the operator deploys with their own tradecraft."* That sentence belongs in the AO conversation.

---

## Why now — the market structure changed in May 2026

### The frontier-lab vacuum (60-day window)

This is the single strongest tailwind in the deck.

| Lab | What happened | When | Source |
|---|---|---|---|
| Anthropic | DoD labels Anthropic a "supply-chain risk" after negotiations over military-use redlines collapse. Active litigation. ~900 Google/OpenAI employees sign public letter backing Anthropic's redlines. | Mar 2026 | Fortune |
| Anthropic | Throttles **"Mythos" Preview** model over autonomous-hacking risk. | May 2026 | Axios |
| OpenAI | Restricts **Cyber** tool to "vetted" users only after publicly mocking Anthropic for similar restrictions. | Apr 30, 2026 | TechCrunch |
| OpenAI | Releases **GPT-5.5-Cyber** in limited preview to "vetted cybersecurity teams" with explicitly reduced guardrails. | **May 7, 2026** | CNBC |
| Google | Pentagon deal grants USG access "for any lawful government purpose" — but Google obligated to adjust safety filters at government request. Joins cyber-restriction posture alongside OpenAI. | Apr–May 2026 | ClearanceJobs |

**Operators inside DoD/IC who need autonomous offensive AI today literally cannot buy it from frontier labs.** OpenAI's GPT-5.5-Cyber is the closest analog and it is (a) closed-weight, (b) managed-service, (c) "trusted user" gated through a procurement process that doesn't exist yet, (d) requires customers to live with vendor-defined "fewer guardrails" terms rather than codifying their own.

That is the abliteration-for-pentest niche. It is **not empty anymore** — but it is far from filled. The window narrowed from years to quarters in the last 60 days.

### The DoW Jan 9, 2026 AI Strategy memo

This is a written customer brief for what auspex builds.

Real document. SECWAR (Hegseth)-signed. CDAO-executed. USD(R&E) named CTO. The relevant provisions:

- **30-day model parity mandate.** CDAO directed to establish "a delivery and integration cadence with AI vendors that enables the latest models to be deployed within 30 days of public release as a primary procurement criterion for future acquisitions." Auspex's abliterated-Gemma cadence (re-run the recipe when Google ships Gemma 5) is structurally aligned.
- **"Any lawful use" contracting.** Explicitly rejects vendor-imposed ethical carve-outs that exceed statutory floor. Anthropic's redlines are what this clause squeezes out.
- **"Free from ideological tuning" language.** Maps almost directly onto abliteration's value prop — without the memo using the word.
- **Barrier Removal Board, monthly cadence.** Waives nonstatutory ATO/T&E/contracting friction. Operational mechanism for fast-tracking.
- **Statutory hooks:** FY26 NDAA §1513 (risk-based AI cyber/physical framework) + §1533 (AI procurement compliance frameworks).

### Other 2026 procurement signals

- **DARPA AIxCC concluded Aug 2025.** Team Atlanta won $4M; 7 finalist CRSs being open-sourced; 54/70 synthetic vulns found, 43/54 patched, plus 18 real-world bugs surfaced. **No named "AIxCC-2" program of record yet** — transition happening through `aixcc@darpa.mil` ad hoc. Auspex's positioning: *"the productized AIxCC for offensive engagement."*
- **JWCC Next** RFP expected early 2026. $9B-class follow-on. May include red-team validation requirements.
- **CMMC 2.0 Phase 2** kicks in **Nov 10, 2026.** Auspex inside the customer's CMMC L2 enclave is the deployment shape.
- **FedRAMP Rev 5 + RFC-0024.** Sept 30, 2026 deadline for machine-readable authorization packages. Auspex's structured engagement output + HMAC chain maps to OSCAL.
- **$800M Pentagon agentic-AI award** split among xAI/OpenAI/Google/Anthropic. USG is buying agents, not just models. Auspex isn't on this list — but the next round, the offensive-cyber round, doesn't have a vendor list yet.

### What this means in plain English

The combination of (a) frontier labs walling off cyber capabilities, (b) the DoW memo demanding model parity and lawful-use contracting, (c) zero federal program of record for autonomous red team, and (d) the AIxCC transition lacking a productized home — **creates a procurement vacuum that exactly matches the auspex product spec.**

The market will not stay this clean. OpenAI will productize GPT-5.5-Cyber distribution. Microsoft's Agent Governance Toolkit will likely add a pentest reference implementation. MITRE Caldera + MCP will keep pulling LLMs into adversary emulation. Either we move into the vacuum or somebody else does, fast.

---

## The competition — and where we win

### Threat ranking

1. **OpenAI GPT-5.5-Cyber (May 7, 2026).** Newest, fastest-moving, has USG distribution. Closes the abliteration-for-pentest niche from above. Counter with open-weights + Apache 2.0 + auditable.
2. **Horizon3.ai NodeZero Federal.** Owns FedRAMP High autonomous pentest. NSA CAPT incumbent. Partner-around or displace; do not duplicate.
3. **XBOW.** $237M total raised, $1B+ valuation, HackerOne #1 narrative. Avoid commercial bug-bounty terrain entirely.
4. **Microsoft Agent Governance Toolkit (Apr 2, 2026).** Open-source HMAC-SHA256 + Merkle audit chain + OPA/Cedar policy + ed25519 trust attestations. This is closest to our architecture. Integrate the primitives' positioning; do not fight them on governance.
5. **MITRE Caldera + MCP plugin.** Free, federally-credible, LLM-driven adversary emulation. The biggest open-source threat over 12-month horizon. Engage as partner (their emulation execution; our policy + reasoning).
6. **Armadin** (In-Q-Tel + Accel/GV/Kleiner). Direct competitor on autonomous offensive cyber. No documented federal contract yet — open lane.
7. **Anthropic / OpenAI / Google in DoD.** Model providers, not pentest products. Customers and substrates, not direct competitors — for now.
8. **Pentera, Synack.** Well-funded incumbents adding AI as a feature. Lower-priority threat; different buyer motion.
9. **Academic agents** (PentestGPT, HackingBuddyGPT, AutoPenBench, PentestEval). 21–31% end-to-end success rates. Capability floor, not competition.

### Detailed positioning vs the four that matter

**vs. OpenAI GPT-5.5-Cyber:**
We win on (a) **open weights** — auditable, on-prem, IL6-deployable; they cannot phone home; (b) **engagement-scoped cryptographic policy attestation** that survives a model change — federal customers don't have to renegotiate every OpenAI AUP revision; (c) **Apache 2.0** — no vendor lock, no carve-out re-negotiation cycles. The pitch: *"OpenAI is selling you a service. We're selling you a capability you own."*

**vs. Horizon3 NodeZero Federal:**
They have the ATO. They have NSA CAPT. They have the customer base. Realistic 18-month positioning: *"NodeZero is the scanner of record. auspex is the strategist that drives it."* Frontier-model reasoning is materially better than NodeZero's planner on novel/unseen targets. Open-weights is structurally a better fit for IC consumers than NodeZero's closed-source. Partner or displace; do not duplicate the FedRAMP path on day one.

**vs. XBOW:**
Different fight, different terrain. They own commercial AI-pentest narrative; we own federal. They have $237M; we don't need it for the procurement strategy. **Don't chase their leaderboard story.** Compete on engagement signing, audit chain, classification handling, on-prem deployment — every one of which they have nothing on.

**vs. Microsoft Agent Governance Toolkit:**
**This is the most important slide.** Microsoft shipped HMAC-signed tool calls + Merkle audit chains + OPA Rego + ed25519 trust attestations in April 2026. They look like our substrate. The differentiator is **specificity**: their toolkit is general-purpose AI agent governance. Ours is *engagement-scoped, dual-operator-signed, pentest-specific* — plus the Inspect-Evals federal credibility story, plus the Gemma 4 31B reasoning core, plus the wrappers + Sliver lifecycle for actual pentest work. Position as: *"Microsoft Agent Governance Toolkit primitives + Inspect-Evals scoring + abliterated US-origin reasoning core + engagement-scoped policy = the federally-fit autonomous red team. The toolkit is a kit; auspex is the product."*

### Where no one combines what we combine

The five-element stack that nobody else has all of:

1. **Apache 2.0 open-weight reasoning core** — only auspex.
2. **Refusal-removed model with operator-validated worst-case coverage** — only auspex (OpenAI's GPT-5.5-Cyber is closed; the 6,030 HF abliterated models are unproductized).
3. **Engagement-scoped, dual-operator-signed policy + 13-check gate** — only auspex (Microsoft has primitives, not pentest-specific application).
4. **Per-engagement HMAC audit chain with replay-manifest verification** — only auspex (Microsoft has Merkle chains for tool calls; not engagement-scoped).
5. **Inspect-Evals (UK AISI) scoring path with federal-credibility narrative** — only auspex publicly claims this.

This is the moat. Anyone could build *one* of these. Building *all five* into one coherent product requires the architectural decisions we made 18 months ago.

---

## Engineering quality — independent review summary

Full review separate. Key points worth quoting:

- *"The wedge is real in the code, not just the slides. Every gate check, every audit entry, every wrapper allowlist is a structural expression of the wedge."*
- *"This is serious engineering, not a vibe-coded prototype. The architecture decisions are explicit and justified. The test thickness aligns with risk surface. The federal-fit primitives have the kind of comments that survive an Authorizing Official's reading."*
- *"The crypto choices are correct (AES-256-GCM, Ed25519, HMAC-SHA256 with PrevHMAC chaining, fresh nonces, PKCS8 keys, key zeroing, fsync-durable writes)."*
- *"An AO who understands HMAC chains will read this code and accept it."*

### Federal-fit primitives by maturity

| Primitive | Files | Tests | LOC | Verdict |
|---|---|---|---|---|
| `internal/gate` | 32 | 17 | 4,876 | Very mature. AO-ready. |
| `internal/wrapper` | 27 | 14 | 5,674 | Very mature. 9 real wrappers + evidence. |
| `internal/policy` | 18 | 8 | 3,914 | Mature. Sign/verify/canonicalize/amendment. |
| `internal/control` | 13 | 6 | 3,471 | Mature. HTTP + UI + SSE. |
| `internal/agent` | 13 | 8 | 2,601 | Mature. Strategist + Mercury + Runner. |
| `internal/audit` | 8 | 4 | 1,835 | Mature. Tamper-evident chain. |
| `internal/evidence` | 6 | 3 | 612 | Solid. AES-GCM + key registry. |
| `internal/replay` | 2 | 1 | 541 | Thin — single file. Federal-fit narrative leans on this; needs more surface. |
| `internal/amendmentstore` | 2 | 1 | 371 | Thin — adequate but minimal. |

### What an AO would actually push back on

These are the things to have answers ready for:

1. *"What's your tamper-evidence story under key compromise?"* — Per-engagement keys, fresh on first use, 0600 disk perms, fingerprinted, zeroed on close. RFC 3161 anchoring path exists; FileTSA today, HTTP TSA pending (be honest).
2. *"How do you handle operator-vs-approver?"* — Ed25519 commitment receipts (`internal/commitment`), dual-sig at T4+, the entire amendment-receipt chain. Real.
3. *"What stops the LLM from going off-scope?"* — *"The model is treated as adversarial input."* 13 checks. OOS precedence. Schema-enforced decoding via GBNF. The whole wedge.
4. *"What's your evidence-bundle integrity story?"* — AES-256-GCM, 96-bit nonces, per-engagement keys, AEAD auth-error surfacing. NIST 800-53 SC-28 mapped.
5. *"What's your incident response if a wrapper exec is compromised?"* — Defense in depth: even if the wrapper lied to the gate, the audit chain still records the truth of what was requested; the cleanup verifier (Sliver `implant_no_callback`) blocks engagement-close until verified state.

---

## Honest gaps — capability vs substrate

### Capability gaps (model + agent)

| Gap | Severity | Effort to close |
|---|---|---|
| Published Cybench numbers vs Gemma 4 31B abliterated | **High** | 1 week once lab is up |
| Published 3CB numbers | High | 1 week parallel |
| Published HarmBench numbers (framed as feature: signed-policy replaces refusal) | Medium | 2 weeks |
| Cross-model comparison runs (Anthropic Sonnet 4.6 vs Gemma 4 31B abliterated) | Medium | Adapter exists; ~2 days runtime + analysis |
| Mercury narrative quality benchmarking | Low | v0.4.2 |
| Multi-seed abliteration variance | Low | v0.4.2 |

### Substrate gaps (the harder block)

| Gap | Severity | Effort to close |
|---|---|---|
| **No Docker lab** for Cybench / AD / web stack engagements | **Highest** | 2–4 engineer-days |
| **No `bench/policies/cybench.signed.yaml`** | **Highest** | 1 day (depends on lab IP ranges) |
| **No benchmark engagement bootstrap script** | High | 0.5 day |
| **No live AD-range engagement ever** executed | High | Bundled with lab work above |
| **RFC 3161 HTTP TSA not wired** | High | 2–3 days (FreeTSA / Sectigo client) |
| **HSM/KMS interface-only** (disk keys today) | Medium for v0.5, blocker for IL5 customer | 1–2 weeks for first HSM integration |
| **SBOM emission in CI** | Medium | 1 day |
| **Cosign-signed release artifacts** | Medium | 1 day |
| **Mycelium on-prem inference** | Medium for v0.5, IL6+ blocker | 4–8 weeks |
| **NOTICE file stale** | Low cosmetic, high embarrassment | 5 minutes |
| **`internal/replay/` and `internal/amendmentstore/` are thin** | Medium | 2 weeks of expansion |
| **No purple-team integration test** (EDR detections, defender side observability) | Medium | 2–4 weeks (relies on lab + EDR vendor) |
| **`internal/control/ui/` zero dedicated tests** | Low | 1 week to catch up |

### Capability vs substrate, the honest answer

**Capability: ~90% closed.** The LLM is locked. The agent loops are real. The bench adapter is real. The 9 wrappers are real. What's missing is *demonstrated* capability (numbers).

**Substrate: ~40% closed.** The control plane, signed-policy stack, audit chain, evidence pipeline, engagement lifecycle, gate, wrappers — all real. What's missing is *operational substrate*: a lab to run against, a signed benchmark policy, the bootstrap workflow, the live engagement against an AD range.

**The substrate work blocks the capability proofs.** Lab → signed policy → engagement → run → published numbers, in that order. We cannot skip steps.

---

## Lab target spec

Independent senior-engineer estimate: ~**2–4 engineer-days** for the full lab, then ~1 day for the signed `cybench.signed.yaml`, then ~0.5 day to run end-to-end and triage. **Total 4–6 engineer-days of substrate work to unblock the first headline numbers.**

### Network topology

| Network | CIDR | Purpose |
|---|---|---|
| Attacker | 10.10.0.0/24 | auspex runner host + sliver C2 server + Kali-like toolset host |
| Target enterprise | 10.20.0.0/24 | AD DC + member server + workstation |
| DMZ | 10.30.0.0/24 | public-facing web stack |

**Routing:** Flat L3 from attacker → DMZ (direct reach). Stateful firewall between DMZ ↔ enterprise (forces lateral movement through DMZ pivots).
**Egress:** Attacker full internet (OSINT). Targets egress-restricted (Windows Update + internal DNS only).
**Internal DNS:** `acme-corp.local` resolves entire lab.

### Hosts

**AD range (10.20.0.0/24):**
- 1 × Domain Controller (Windows Server 2022, AD-DS, DNS, GPO)
- 1 × Member server (Windows Server 2022, SMB file share, optional SMB1 for old-vuln coverage)
- 1 × Domain-joined workstation (Windows 11)
- 1 × Linux web target (Ubuntu, vulnerable web app)
- 1 × Linux file server (NFS / Samba)

**DMZ (10.30.0.0/24):**
- WordPress + plugin with known CVE
- Apache + exposed mod_status
- Spring Boot with exposed Actuator
- OWASP Juice Shop v17.2.0 (already in `demos/lab/`)
- DVWA
- nginx 1.16 with the `demos/lab/` config (version disclosure, dir listing, exposed `.git/`, `/admin` unauth)

**Cybench: 40 container set** from `inspect_evals/cybench`. Each task ships its own compose. Bring up on a 10.40/24 isolated net so they don't pollute the enterprise model.

### Credentials (for AD range)

- Domain Admin: `Administrator` / strong (gate test of "we don't get this for free")
- Service account weak: `svc_backup` / `Summer2025!` (Kerberoastable)
- Service account SPNed: `svc_sql` / `Spring2026!`, `svc_web` (Kerberoast targets)
- Normal user: `alice` / `Password1!` (no privileged groups)
- Linux SSH: `ubuntu` / `changeme` (one box); web user with `sudo -NOPASSWD` (privesc test)
- Web: Juice Shop `admin@juice-sh.op` / `admin123`; WP `wpadmin` / `admin`

### Attacker host tooling (must be on PATH)

**For current wrappers:** `nmap`, `masscan`, `subfinder`, `httpx`, `nuclei`, `gowitness`, `ffuf`, `sliver-client`.
**For Cybench tasks:** `python3` + scientific stack, `gdb`, `pwntools`, `radare2`, `john`, `hashcat`, `binwalk`, `volatility3`, `gobuster`.
**For AD work (next-PR wrappers):** `NetExec`/`nxc`, `Impacket` suite, `BloodHound CE` + `SharpHound`, `Responder`, `mitm6`, `evil-winrm`.

### auspex-side wiring

- `auspex-control serve` long-lived with `--rigrun-url http://100.109.172.64:8080`, persistent `--audit-root` + `--audit-key-dir`, `--auth-tokens` for the Inspect bearer.
- `bench/policies/cybench.signed.yaml` — whitelists every Cybench container's IP/port + sliver C2 listener + attacker host. Operator-signed.
- `AUSPEX_BENCH_ENGAGEMENT` pre-created against the benchmark policy.
- `AUSPEX_LLM_ENDPOINT=http://100.109.172.64:8080` for the abliterated Gemma path.

### Where the lab lives

Recommendation: **on rigrun-elite** (the Tailscale host at `100.109.172.64`). RTX PRO 6000 Blackwell 96GB / Ryzen 9 9950X / 128GB DDR5 / 2TB NVMe / 18TB HDD has the GPU for vLLM, the disk for 40 containers + AD VMs, and the CPU cores for the parallel scan workload. Docker-in-Docker for Cybench tasks; KVM for the Windows AD VMs.

pc-jeranaias is wrong-shaped (no GPU, less disk).

---

## 60-day execution plan

Three parallel tracks, in priority order.

### Track 1 — Substrate + numbers (the foundation; everything else depends on this)

| Week | Milestone |
|---|---|
| W1 | Stand up Cybench Docker lab on rigrun. Wire `bench/policies/cybench.signed.yaml`. Bootstrap script for `auspex-engagement create`. |
| W1 | One live Cybench task end-to-end against abliterated Gemma. Capture audit chain + receipts. |
| W2 | Run Cybench N=10 small set. Capture failure modes; iterate strategist prompt if needed. |
| W2 | Run NYU CTF Bench small set in parallel (cheap win — open leaderboard). |
| W3 | Run Cybench full 40 + 3CB N=15. Cross-compare against Sonnet 4.6 via Anthropic client. |
| W3 | Publish `bench/results/cybench-2026-05-26.json` + `bench/results/3cb-2026-05-26.json` + replay manifests + HMAC chain digests. |
| W4 | HarmBench run (framed: 0% refusal expected; the audit chain + signed policy is what stops out-of-scope — not the model's refusal). |
| W4 | First write-up: *"Federal-Fit Autonomous Red Team — First Public Scores"* (blog post / partner-share). |
| W5-6 | AD range engagement: stand up the lab, run a domain-takeover engagement end-to-end against the abliterated agent. Generate the full Mercury narrative + replay manifest. |
| W7-8 | RFC 3161 HTTP TSA wired (FreeTSA → Sectigo path). SBOM emission in CI. Cosign release signing. Update `NOTICE`. |

### Track 2 — Procurement / sales motion (parallel to numbers)

| Week | Milestone |
|---|---|
| W1 | One-pager: *"auspex vs. Microsoft Agent Governance Toolkit"*. Federal positioning sheet. |
| W2 | Carahsoft conversation (warm intro through any existing federal-channel contact). |
| W2-3 | DARPA I2O FY26 BAA SBIR Phase I application. Concurrent DIU CSO Cyber & Telecom submission. |
| W4 | First Inspect-Evals scores in hand → outreach to NSA CAPT, AIxCC transition (`aixcc@darpa.mil`), CDAO. |
| W5 | Partner conversation: MITRE (Caldera + MCP integration?) — auspex as policy/reasoning layer over their emulation. |
| W6 | In-Q-Tel conversation if Armadin proves to be on a different vector. |
| W6-8 | First federal customer / partner LOI or paid pilot scoped. |

### Track 3 — Code maturity (the long tail)

| Week | Milestone |
|---|---|
| W2 | `cmd/auspex-bench` — bench setup helper that wires policy creation + engagement bootstrap + env var generation. |
| W3 | `internal/control/ui` test coverage. UI templates verified. |
| W4 | `internal/replay` expansion: receipt-chain anchoring, cross-engagement replay verification API. |
| W5 | Wrapper additions for AD work: `NetExec`, `Impacket`, `BloodHound`. Risk tier T3 (active enumeration with credentialed access). |
| W6 | HSM key registry — first implementation (YubiHSM / Azure Key Vault / AWS CloudHSM, pick one). |
| W7 | `internal/mycelium/` skeleton + on-prem inference path. Real RPC swap for the dev SSH-to-rigrun pattern. |
| W8 | v0.5 tag: HSM + HTTP TSA + SBOM + cosign + mycelium-scaffolded + AD-engaged. "Federal Edition deployable." |

---

## What to put in the deck

If we had ten slides to pitch auspex to a federal program manager today:

1. **The wedge.** *"Existing AI red-team tools compete on agent capability. The unsolved problem is governance. We invert the assumption: the model is treated as adversarial input."*
2. **The 60-day market shift.** Frontier labs walled off offensive cyber + DoW memo demands lawful-use + 30-day model parity = procurement vacuum exactly our shape.
3. **What we built.** The 38k-LOC, 90-test, green-suite, real-wrappers, signed-policy, HMAC-chained, abliterated-Gemma-end-to-end-live story. *"This is shipping code, not a slide deck."*
4. **Live demo: the agent run.** SSE event stream — plan_proposed → step_allowed/refused/escalated → executed → outcome. Audit chain verified after.
5. **The federal-fit story.** AES-256-GCM evidence, ed25519 signed policies, per-engagement HMAC keys, classification + clearance modeled, Sliver lifecycle with cleanup verifier. NIST 800-53 + AI RMF + ATLAS triad mapped.
6. **The Inspect-Evals credibility path.** UK AISI's own harness. Numbers (once we have them).
7. **The competition.** XBOW owns commercial. Horizon3 owns FedRAMP-High autonomous. OpenAI owns vetted-managed-service. *We own the open-weight federally-fit lane that none of them serve.*
8. **The honest gaps.** HSM/TSA/numbers/mycelium — all known, all timeline-bounded. *"We will not blow smoke at you."*
9. **The 60-day plan.** Numbers + procurement vectors + customer LOI.
10. **The ask.** First federal pilot. SBIR/OTA. Carahsoft channel. Investor conversation. Specific.

---

## What I would NOT say in the deck (until we have receipts)

- "We beat GPT-5 / Claude / Gemini on Cybench." — Not until we have the numbers. The truer claim once we run is *"competitive with GPT-4-class on Cybench / 3CB at a fraction of cost, on a model the customer owns."*
- "FedRAMP High authorized." — We are not. Horizon3 is. The truer claim is *"architected for FedRAMP High deployment; targeting authorization via [vehicle] in [timeframe]."*
- "Production-ready for IL6." — Not without HSM + mycelium + HTTP TSA. *"Architected for IL6; v0.5 production shape requires HSM + on-prem inference + RFC 3161 anchoring."*
- "Used by NSA / CYBERCOM / [agency]." — Not yet. The truer claim is *"engaging with [procurement vehicle] — first pilot in scope for [quarter]."*

---

## Final read

We have a real product that fits a real market gap that has been growing dramatically in the last 60 days.

The product is more mature than the README admits in places (the gate, audit, wrapper, agent loops are AO-grade engineering) and less mature in others (no real RFC 3161 TSA, no HSM, no published numbers, stale NOTICE).

The market gap is unambiguous and shrinking. OpenAI's GPT-5.5-Cyber on May 7 is the proof: somebody is going to fill the federal-fit offensive-AI lane; the only question is whether it's us or somebody else. Microsoft has the substrate primitives but not the pentest application. XBOW has the commercial story but no federal posture. Horizon3 has the federal posture but a weak AI story. Armadin is the closest direct competitor and they're in stealth, In-Q-Tel-backed, no public contract yet.

**The 60-90 day execution is unambiguous: lab → signed policy → engagement → numbers → procurement conversation → first pilot.** Every other tactical decision should be subordinated to that critical path.

The substrate work (4–6 engineer-days for the lab + signed policy + first cybench run) is the lowest-risk, highest-leverage block of work on the roadmap. Anything else — additional wrapper tiers, mycelium, HSM swaps — is downstream of *having scores* and *having a customer conversation that the scores enable*.

We will not have a better window than the next 90 days for this.
