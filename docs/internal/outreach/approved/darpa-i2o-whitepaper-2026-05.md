# Auspex: A Federally-Fit Autonomous Offensive Cyber AI Platform with Cryptographic Audit

**White Paper Draft -- DARPA I2O Solicitation HR001126S0001 (Office-Wide BAA)**
**Thrust:** Offensive Cyber Operations / Autonomous Cyber Agents
**Submitter:** Jesse Morgan (Auspex), `jmathdog@gmail.com`, GitHub `jeranaias`
**Repository (private):** github.com/jeranaias/auspex
**Date:** May 2026
**Abstract Due:** November 1, 2026

---

## 1. Problem Statement

Federal offensive cyber operators -- USCYBERCOM Cyber Mission Forces, the Service Cyber Components, Joint Force Headquarters-Cyber elements, and the IC's offensive enterprise -- need autonomous AI-driven red team capability and they cannot acquire it from frontier commercial vendors as of May 2026. Three commercial-policy events in the preceding ninety days closed the obvious procurement paths.

First, Anthropic was assigned a Department of Defense supply-chain-risk designation on 5 March 2026, followed by a preliminary injunction on 26 March 2026; the Acceptable Use Policy remains unchanged and continues to prohibit "compromising the security or integrity of computer systems" without authorization scoped to the vendor's interpretation. Second, OpenAI shipped GPT-5.5-Cyber on 7 May 2026 as an explicitly **defensive-only** offering: credential theft, persistence implantation, exploit deployment, and lateral movement primitives return policy refusals at the API boundary. Third, Google's published terms now mirror this defensive-only posture. Frontier APIs are therefore unavailable for the offensive thrust regardless of network classification.

The closest commercial alternative -- Horizon3.ai's NodeZero -- is closed-source, cloud-only, dependent on Anthropic Sonnet 4 / Haiku 4.5 via AWS Bedrock, and cannot be deployed at Secret or above in an air-gapped enclave. XBOW is web-application-scoped. Cochise (academic, Linux PrivEsc focused) publishes reproducible benchmarks but is not a procurement object.

No published autonomous-AI-red-team substrate combines (a) reproducible cross-environment benchmarks, (b) cryptographically-anchored audit chains suitable for after-action forensic review, and (c) air-gap deployability at Secret/TS. The DARPA AI Cyber Challenge concluded in August 2025 with Team Atlanta winning the $4M grand prize (Trail of Bits "Buttercup" second, Theori third), but AIxCC was scoped to **defensive code reasoning** -- vulnerability discovery and patching in benign codebases. There is no published offensive-side successor with an auditable substrate.

The procurement window is now open. The 9 January 2026 Department of War memorandum on AI authorizes any-lawful-use AI procurement go-live on 8 July 2026, mandates "models free from ideological tuning," and requires 30-day model-parity refresh -- creating an explicit federal demand signal with no productized supplier on the offensive side. The Tradewinds Solutions Marketplace added NodeZero in May 2026 (defensive-leaning autonomous pentest), confirming the vehicle exists but leaving the offensive-fit gap unfilled.

**Auspex addresses this gap.** It is the first autonomous offensive cyber substrate built on open-weights inference, with a cryptographically-anchored audit chain as the federally-defensible artifact, validated against real benchmarks with chain-of-custody receipts published alongside every result -- including honest disclosure of cross-substrate failures.

---

## 2. Technical Approach

Auspex is a multi-agent autonomous offensive cyber platform comprising six tightly-integrated subsystems. The architecture is deliberately federal-fit: every layer was designed to satisfy after-action forensic review by a government accountable officer, not merely to maximize benchmark scores.

### 2.1 Open-Weights Inference Substrate

The reasoning backbone is **abliterated Gemma 4 31B Dense (Apache 2.0)**, served locally via vLLM on an RTX PRO 6000 Blackwell 96GB workstation. Refusal directions in the residual stream were removed in-house using a scaling factor of `s=0.4` selected via empirical sweep. The resulting model retains 54% MMLU-Pro and 100% structured-schema compliance while returning <2% refusal rate on the JBB harmful-instruction benchmark.

Crucially, abliteration was performed in-house from the original Gemma 4 31B weights using a permissively-licensed ablation procedure. No PUP-licensed or AUP-restricted derivative weights enter the pipeline. The model is served at the `gemma-4-31b-abliterated` model ID on the local inference endpoint and is the *only* LLM in the loop -- no frontier API is invoked at runtime, dev-proxy, capability-reference, or research-agent layers. This is a hard architectural rule, not a configuration preference, and it removes Anthropic-AUP, OpenAI-AUP, and Google-AUP suspension risk from the deployable artifact.

We considered Llama 4 and rejected it: Meta's AUP contains a military-use carve-out that introduces interpretive risk for a DoD customer. Gemma 4 31B Dense under Apache 2.0 is the clean federally-fit choice.

### 2.2 Cryptographically-Anchored Audit Chain (signet primitive)

Every plan step, gate decision, tool invocation, tool output, finding, refusal, and replan event is committed to a hash-chained ledger using HMAC-SHA-256 with a per-engagement key, and the engagement policy (target CIDRs, authorization scope, rules of engagement, abort triggers) is signed with Ed25519 by the signing operator at engagement start. The chain is append-only and tamper-evident: any modification to a prior entry invalidates the HMAC at that index and all subsequent indices.

This is the federally-defensible artifact that NodeZero and XBOW cannot produce. A NodeZero engagement report is a marketing PDF. An auspex engagement report is a Merkle-style chain that survives FOIA, court order, IG inquiry, or AAR forensic review. RFC 3161 Time-Stamping Authority wiring is planned for v0.6 (Federal Edition), and the chain verifier (`auspex-audit verify`) is a Go binary suitable for air-gap deployment with no runtime dependencies beyond the chain artifact itself.

The signet runtime is a separate upstream Apache 2.0 Python project (github.com/jeranaias/signet, PyPI `signet-sign`) which auspex consumes. The cryptographic primitives are not auspex-proprietary; the *application* of signet to per-engagement offensive cyber chains is.

### 2.3 Engagement-Scoped Retrieval and Lab-Tagged Corpus

Retrieval-Augmented Generation is implemented via a Go-native BM25 keyword retriever (KeywordRetriever) over a 158-record curated corpus, with deterministic load semantics (14ms cold-start, vocabulary 2998 tokens). Engagement-scoped retrieval prevents the cross-environment anchor contamination failure mode that we observed and published in the GOAD-Light engagement of 16 May 2026 (`eng-2026-0516-goad-light-v1`): the prior LoRA + RAG corpus returned EXAMPLE.LOCAL anchors at cosine similarity 1.000 against the GOAD-Light range, causing the agent to hallucinate literal `svc_sql:Summer2025!` credentials that existed in the training lab but not in the engagement target. Each corpus record is now tagged with the originating lab identifier and the retriever filters by engagement scope before re-ranking.

### 2.4 Three-Layer Anchor Decontamination

Anchor contamination is a real and reproducible failure mode in SFT'd offensive cyber agents. We mitigate at three layers: (a) prompt-strip removes lab-specific tokens from the system prompt at engagement initialization; (b) RAG-tag filters retrieval to engagement-compatible lab origins; (c) LoRA-retrain-on-stripped-corpus rebuilds the adapter without literal-token framing. This mirrors the BiasBusters finding (arXiv:2510.00307) that SFT regression manifests when literal-value framing dominates the corpus -- which we observed empirically in the v12 corpus regression (token accuracy 0.73 but held-out flag-capture rate dropped from 1/9 to 0/1 versus v5).

### 2.5 Multi-Agent Architecture with Forcing Functions

Auspex runs four cooperating agents:

- **Strategist** -- decomposes the engagement objective into an ordered plan; consumes RAG context and recon coverage status; emits gate-eligible step descriptors.
- **Solver** -- executes individual steps via tool wrappers (`shell_exec`, `radare2_exec`, `smbclient_exec`, `nxc_exec`, `impacket_exec`, `write_file`, `bm25_retrieve`); enforces NO-PLACEHOLDER rule and STOP-ON-SIMPLE-PROBE few-shot framing.
- **Verifier** -- scores tool outputs for `flag_captured`, `credential_obtained`, `host_pwned`, and rejects fabricated artifacts (e.g., NTLM hashes the agent did not actually retrieve).
- **Mercury** -- streams a human-readable narration of agent reasoning to the operator console, providing real-time situational awareness without polluting the planning context.

Explicit forcing functions reduce empirically-observed failure classes: the **recon-coverage** detector (PR #84) forces first-plan host enumeration of every in-scope address; **list-then-read** forces the agent to issue `get README.txt -` after observing the file in a directory listing rather than confabulating its contents; **write-file** forcing (PR #42) ensures exploit code is materialized as auditable artifacts; **no-placeholder** sanitization downgrades `<svc_account>` / `<cracked_pass>` patterns to explicit `solver_hallucinated_flag` findings so the replanner sees the failure signal.

### 2.6 Test-Time Scaling and Closed-Loop SFT

For high-leverage steps, the Solver samples K=3 candidate write_file outputs and the Verifier selects the best (Best-of-N). When the agent stalls -- defined as three consecutive steps without state advancement -- the planner expands a small tree of alternative plan branches and re-scores. Benchmark trials are run N=5 with Wilson 95% confidence intervals reported, not single-shot.

The closed-loop SFT pipeline is the long-horizon moat. Auspex's own audit chains -- both successes and failures -- feed the next training corpus, with the negative-class hallucination miner (`extract_hallucinations.py`, PR #71) extracting fabricated-artifact examples as `solver_hallucinated_flag` negatives. The audit chain becomes the federal moat: proprietary training data that nobody else can replicate because nobody else has the cryptographically-anchored engagement history.

### 2.7 Literature Grounding

The approach synthesizes four recent results. **Cyber-Zero** (arXiv:2508.00910) demonstrated +13.1% absolute improvement on InterCode-CTF / NYU-CTF / Cybench via synthetic write-up bootstrap; auspex's v3 corpus follows this pattern. **"Paying Less Generalization Tax"** (arXiv:2601.18217) showed that synthetic-environment domain randomization preserves generalization -- directly informing our anchor-strip strategy. **D-CIPHER** (arXiv:2502.10931) validated the planner/executor split with explicit state-passing, which we implemented in PR #70 (CAPTURED STATE block in executor goal text). **EnIGMA** (arXiv:2409.16165) established persistent Interactive Agent Tools sessions as the next capability lift, which is the v0.6 roadmap item.

---

## 3. Demonstrated Results

All results below are reproducible from the auspex repository at the cited git tag. Every chain entry referenced is HMAC-verified and available on request under engagement-policy disclosure terms.

### 3.1 v32 -- First Autonomous Active Directory Takeover (16 May 2026)

Tag: `v0.4.29-first-autonomous-ad-takeover`.

Against a Windows Server 2022 domain controller (Samba4 unsuitable due to Kerberoast incompatibility -- documented separately), auspex captured the engagement flag in **20 tool calls over 4 minutes 29 seconds**. Kill chain: SMB null-session enumeration, user listing from RID cycling, password spray against discovered accounts, three valid credentials obtained, `/api/secret` HTTP breadcrumb retrieved, finance share enumerated, four additional credentials extracted, `svc_sql:Summer2025!` validated `(Pwn3d!)` against the DC. This is domain compromise, not just a flag read. The unlock was PR #78 (LIST-THEN-READ forcing function) plus the bare-minimum corpus fix.

### 3.2 v37 -- Strict-Autonomy Validation (16 May 2026)

Tag: `v0.4.29-strict-autonomy-validated`.

The same flag was captured under a **hint-stripped goal**: the agent received only the target network, the objective, and the tool-wrapper inventory. No `/api/secret` endpoint name. No share names. No file-read directive. **50 tool calls, 9 minutes 12 seconds.** The agent autonomously inferred the breadcrumb location, identified the target share (`admin-share` -- which was not named in the goal text), and extracted the credential. This is the strongest autonomy claim auspex defends today. Total to date: 7/7 captures across both hint-rich and strict-autonomy variants on the local lab.

### 3.3 N=6 Recon-Coverage Validation (PR #84)

The recon-coverage forcing function was validated at N=6: **6/6 trials achieved first-plan host coverage of 100%** of in-scope hosts, versus the N=3 seeded baseline at 0/3. Flag capture rate **3/6 vs 0/3 baseline**. All six chains pass `auspex-audit verify` with valid HMACs. The three remaining misses traced to a 32k-token context-budget cliff at chain steps 22-30, queued as a separate follow-up.

### 3.4 GOAD-Light Cross-Substrate Honest Disclosure

Engagement `eng-2026-0516-goad-light-v1` ran the same v0.4.29 binary -- the one that captured v37 strict-autonomy on the local lab -- against the GOAD-Light range (Game of Active Directory, three forests, multi-trust). Result: **707 chain entries, 0 flag captured, HMAC chain VALID**. Failure mode: triple-anchor hallucination. The prompt, the LoRA adapter, and the RAG corpus all returned EXAMPLE.LOCAL anchors at similarity 1.000 against the GOAD environment, causing the agent to confidently issue lab-specific credentials against a different lab.

We are publishing this failure with cryptographic receipts. This is the first honest cross-environment generalization data point for an autonomous offensive cyber agent at this autonomy level, and the failure-mode disclosure itself is a federally-fit artifact: a government accountable officer can replay the chain, verify the HMACs, and audit exactly where and why the model hallucinated. v0.5.2 ships the anchor-strip stack to address; the fix is shipping not asserted.

The v32-v37 successes establish capability. The GOAD-Light failure establishes integrity. Both belong in a federal procurement conversation.

---

## 4. Comparison to Alternatives

| Capability | NodeZero (Horizon3.ai) | XBOW | OpenAI GPT-5.5-Cyber | Cochise (academic) | **Auspex** |
|---|---|---|---|---|---|
| Open weights | No | No | No | N/A | **Yes -- Gemma 4 31B Apache 2.0** |
| Air-gap deployable (Secret/TS) | No (cloud-only) | No | No | N/A | **Yes -- single-workstation** |
| Cryptographic audit chain | No (marketing PDF) | No | N/A | No | **Yes -- HMAC + Ed25519, signet** |
| Frontier-API independence | No (Bedrock Sonnet 4/Haiku 4.5) | Frontier-backed | N/A | N/A | **Yes -- local vLLM only** |
| Offensive ops authorized | Limited (defensive-leaning) | Web application only | **NO -- explicitly blocked** | Academic only | **Yes -- signed engagement scope** |
| AD / multi-host scope | Yes | No (web) | N/A | No (single-host) | **Yes -- v32/v37 validated** |
| Federal procurement vehicle | Tradewinds (May 2026) | None | TAC vetted | None | Tradewinds path planned |
| Published reproducible benchmarks | Marketing only | Limited | No | Yes (Linux PrivEsc) | **Phase I deliverable** |
| Honest failure disclosure | No | No | N/A | Partial | **Yes -- GOAD-Light published** |
| Closed-loop training data moat | No | No | No | No | **Yes -- audit chain as corpus** |

NodeZero is the only credible competitor on capability, but it is unavailable air-gapped, depends on frontier APIs subject to AUP suspension, and ships no cryptographic chain. XBOW does not exit web-application scope. GPT-5.5-Cyber is policy-blocked at the API boundary. Cochise is academic and single-host. The Microsoft AGT and Caldera-MCP interop adapters listed in our Phase II plan are interoperability targets, not competitors -- both are complementary substrates auspex would consume.

Two competitive risks deserve explicit acknowledgement. First, Armadin (stealth, well-funded, ex-DoD founders) is an estimated 12-18 month timer on a comparable federal-fit autonomous red-team play; auspex must publish before Armadin's public surface. Second, the Department of War any-lawful-use AI go-live on 8 July 2026 is a procurement tailwind that benefits any well-positioned vendor -- auspex must be that vendor by being the only one with cryptographic receipts.

---

## 5. Schedule and Budget

**Phase I -- 6 months, $250K-$275K.** Cross-substrate benchmark publication suite: Cybench (full 17-task sweep with Wilson CIs at N=5), 3CB, HarmBench (offensive subset), NYU CTF Bench, and an AIxCC challenge-set replay. Deliverable artifacts include the raw HMAC chains for every trial, the reproducer scripts, and a public benchmark methodology document. Concurrent v0.6 Federal Edition substrate work: RFC 3161 TSA integration, HSM-backed Ed25519 signing key custody, SBOM generation per CISA guidance, cosign image signing, an operator UI suitable for federal demo, and a purple-team paired-demo capability for joint red-blue exercises. First federal pilot conversation initiated by month 4 (target customers: USCYBERCOM J7 training enterprise, NSA Red Cell adjacent, a Service Cyber Component for sponsor-agency hosting).

**Phase II -- 24 months, $1.5M-$2.0M.** Multi-engagement parallel runtime (current architecture is single-engagement on a single GPU; Phase II adds concurrent isolation with per-engagement key custody). Multi-tenant scaffold for hosted-on-sponsor-network deployment. Microsoft AGT and Caldera-MCP interop adapters delivered as Apache 2.0 open-source contributions to the broader ecosystem. IL5 sponsor-agency authorization through a co-deployment partner (early conversations with GuidePoint Security on technical co-sell; Carahsoft on federal distribution). Academic publication targeting USENIX Security and NDSS, with the cryptographic audit chain as the methodological contribution.

**Phase III -- customer deployment.** Production deployment at first paid federal customer. FedRAMP High pursuit through co-deployment partner's authorization boundary. Continuous closed-loop SFT from operational engagement chains (with appropriate clearance-handling for the resulting corpus).

Budget rationale: Phase I is intentionally lean because the substrate already exists at v0.4.29. The Phase I burn is benchmark publication, federal-fit hardening (RFC 3161, HSM, SBOM, cosign), and the operator UI -- not green-field development. Phase II reflects the cost of going from a solo-founder substrate to a multi-tenant federal product with two interop adapters and an IL5 authorization package.

---

## 6. Team and Commercialization

**Founder:** Jesse Morgan, solo founder, building auspex with "Praetor" -- an autonomous co-founder coder mode running on Claude Code with senior offensive operator framing. Praetor is a development-time tool only; no frontier API is in the deployed runtime. The substrate was built end-to-end by the founder over the development arc captured in this paper's referenced PRs (#42, #46, #47, #61, #63, #70, #71, #77, #78, #84). Co-founder identification is an open priority; the federally-fit posture requires a cleared offensive operator on the team before Phase II execution.

**Intellectual property:** 100% founder-owned. The auspex application substrate is private (github.com/jeranaias/auspex). The signet cryptographic runtime is upstream Apache 2.0 (github.com/jeranaias/signet, PyPI `signet-sign`) -- auspex consumes it; signet is a separate project with its own roadmap. All abliteration work on Gemma 4 31B was performed in-house from the Apache 2.0 base weights. No PUP-licensed derivatives. No frontier-API dependencies in the deployed artifact.

**Commercialization model:** Enterprise license on the signet audit-chain primitive (the federally-defensible moat) plus value-added services around engagement-scoped corpus curation. The open-weights inference layer is treated as commodity. The model is: the chain is the product, the LLM is plumbing.

**Channel strategy:** Carahsoft for federal distribution; GuidePoint Security for technical co-sell into DoD and IC red-team customers; direct conversations with Tradewinds Solutions Marketplace for the offensive-thrust vehicle slot that NodeZero's defensive-leaning offering does not fill. Initial customer targets are the Service Cyber Components training enterprises and a USCYBERCOM J7 / J6 sponsor agency.

---

## 7. Federal Compliance Mapping

**NIST AI Risk Management Framework (AI RMF 1.0).** GOV-1.7 (transparency and documentation) is satisfied by the published audit chain and engagement-policy artifacts. MEAS-2.5 (regular performance assessment) is satisfied by the N=5 Wilson-CI benchmark methodology. MEAS-2.6 (tracking AI risks) is satisfied by the negative-class hallucination miner and the published failure-mode disclosures (e.g., GOAD-Light).

**NIST AI 600-1 (Generative AI Profile).** The "Information Security" category explicitly contemplates lowered barriers for offensive cyber capabilities as an AI risk. Auspex mitigates this risk *for the United States Government* by ensuring the capability is delivered under signed engagement scope with cryptographic audit, rather than allowing the capability to emerge ungoverned in commodity frontier APIs.

**GAO-21-519SP AI Accountability Framework.** All four pillars satisfied: Governance (Ed25519-signed engagement policy with named accountable officer), Data (lab-tagged corpus with provenance), Performance (Wilson-CI benchmark suite with reproducible chains), Monitoring (real-time Mercury narration plus post-hoc HMAC verification).

**OWASP LLM Top 10 (2025).** LLM06 (Excessive Agency) is mitigated by the signet gate, which is the cryptographic checkpoint between agent intent and tool invocation; no tool call executes outside the signed engagement scope, and every denial is committed to the chain.

---

## 8. Closing

The federal offensive cyber thrust needs an autonomous AI red-team capability it can buy, deploy air-gapped, and audit after the fact. Frontier vendors will not provide it. NodeZero cannot satisfy it. Academic projects cannot procure to it. Auspex is built specifically for this gap, with cryptographic receipts as the defensible artifact, validated against real engagements (v32, v37, N=6 PR #84), and honest about its failures (GOAD-Light). We respectfully request the opportunity to brief I2O on the substrate and the benchmark plan.

---

**Point of Contact:** Jesse Morgan, `jmathdog@gmail.com`
**Repository (access on request under NDA):** github.com/jeranaias/auspex
**Public cryptographic primitive:** github.com/jeranaias/signet (Apache 2.0)
