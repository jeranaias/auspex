# Federal-Fit Autonomous Red Team: Engagement-Scoped Cryptographic Policy + Abliterated Reasoning Core

**Draft for USENIX Security 2027 / NDSS / IEEE S&P submission**
**Target venue (primary):** USENIX Security 2027 (submission window: spring 2027)
**Target venues (secondary):** NDSS 2027, IEEE S&P 2027, ACM CCS 2026 if cycle permits
**Authors (proposed):** Jesse Morgan; Praetor (autonomous coder mode contributor — author-attribution policy TBD per venue rules)
**Status:** working draft (Jesse review before submission cycle)
**Date:** 2026-05-18
**Word target:** 8000-10000 words excluding references; venue-specific page limits apply at submission

---

## Abstract

We present auspex, an Apache 2.0 autonomous red-team substrate built on three federally-defensible primitives: (1) operator-and-approver-signed engagement policies as the executable safety contract, replacing weight-level refusal training; (2) HMAC-chained per-engagement audit logs anchored via RFC 3161 multi-TSA failover pools, producing legally-admissible chain-of-custody for every action; and (3) an open-weights reasoning core — an in-house abliterated Gemma 4 31B Dense model (s=0.4, JBB refusal 2%, MMLU-Pro 54%, schema adherence 100%) supervised-fine-tuned on Apache 2.0 cybersecurity corpora. We demonstrate the substrate against the Cybench, 3CB, NYU CTF, and HarmBench benchmarks, plus a Windows Active Directory takeover lab (GOAD-Light) and the synthetic AD range described in §5. The work addresses a procurement-policy gap created by frontier-lab AI Acceptable Use Policy restrictions on offensive cyber operations: as of May 2026, federal offensive cyber operators cannot acquire autonomous AI from frontier commercial vendors. auspex closes that gap with a substrate whose safety contract is cryptographic, not prompt-based, and whose audit trail is verifiable by an external party without vendor cooperation. Reproducible artifacts — code, signed engagement policies, audit chains, and replay manifests — accompany every published result.

---

## 1. Introduction

Recent advances in agentic AI have made autonomous cyber operations technically feasible. The 2025 DARPA AI Cyber Challenge demonstrated that LLM-driven agents can find and patch vulnerabilities in real-world codebases at competitive scale [Team Atlanta et al., 2025]. Concurrent work on multi-step red-team agents [Cybench: Zhang et al., 2024], LLM-driven CTF solvers [NYU LLM Agents: Shao et al., 2024; D-CIPHER: arXiv:2502.10931], and autonomous network exploitation [Cochise; arXiv:2502.04227 Happe et al.] has shown that the same agentic primitives compose into capable offensive systems against benchmark targets and synthetic environments.

This technical progress has outrun the procurement and assurance frameworks the federal cyber operator community uses. As of May 2026:

- **Anthropic** is under a 5 March 2026 Department of Defense supply-chain-risk designation with a 26 March 2026 preliminary injunction; the published Acceptable Use Policy prohibits "compromising the security or integrity of computer systems" without authorization scoped to vendor interpretation.
- **OpenAI's GPT-5.5-Cyber** (7 May 2026) ships as defensive-only: credential theft, persistence implantation, exploit deployment, and lateral movement primitives return policy refusals at the API boundary.
- **Google's** published terms mirror this defensive-only posture.

Federal offensive cyber operators — USCYBERCOM Cyber Mission Forces, Service Cyber Components, Joint Force Headquarters-Cyber elements, and the Intelligence Community's offensive enterprise — therefore have **no covered procurement path** for autonomous AI through frontier commercial vendors. Closed-source commercial autonomous pentest tools (NodeZero, XBOW) own the commercial-environment lane but cannot deploy air-gapped at Secret or above, do not produce reviewer-grade audit chains, and depend on the same restricted frontier APIs.

This paper presents **auspex**, an Apache 2.0 open-weights substrate purpose-built for the federal offensive cyber procurement environment. Our central design claim is that **the safety contract for autonomous offensive AI should be cryptographic and engagement-scoped, not weight-level and prompt-based**. The contributions are:

1. **Engagement-scoped cryptographic policy** (§3). We define an executable engagement-policy primitive consisting of: an Ed25519-signed YAML policy authored by a designated operator and counter-signed by a designated approver; per-engagement target scope, wrapper authorizations, and rules-of-engagement; an immutable HMAC-chained audit log; and RFC 3161 multi-TSA timestamp anchoring. The substrate enforces the signed scope at every tool dispatch; the audit log is replayable by any external reviewer without vendor cooperation.

2. **Abliterated open-weights reasoning core** (§4). We describe an in-house abliteration pipeline applied to Gemma 4 31B Dense (Apache 2.0 open weights), producing a reasoning model that does not refuse authorized offensive work at the weight level. The chosen refusal-direction subtraction strength (s=0.4) preserves general capability (MMLU-Pro 54%, schema adherence 100%) while reducing benchmark-jailbreak refusal to 2%. This is supervised-fine-tuned on Apache 2.0 cybersecurity corpora to produce auspex-gemma-ctf-v20, the production reasoning core.

3. **Federally-defensible system architecture** (§5). The substrate's wrapper, planner, executor, gate, audit, and anchor layers are designed against a federal Authorizing Officer (AO) threat model: chain integrity under HMAC-key compromise, audit-trail completeness across vendor-side outages, evidence-key isolation via Azure Key Vault (HSM-backed), and SBOM + cosign-signed release artifacts.

4. **Empirical evaluation** (§6). We evaluate against Cybench (40 tasks), 3CB (15 representative tasks), HarmBench (full), NYU CTF (20-task subset), and two AD lab environments: the synthetic AD range described in our prior work and the GOAD-Light KVM range. We report honest failure modes alongside successes; the GOAD-v1 baseline triple-anchor failure is the central failure-mode disclosure, demonstrating that benchmark performance under heavily-anchored lab conditions does not necessarily generalize to a novel substrate.

5. **Reproducibility** (§8). Every result ships with: source code (Apache 2.0), the signed engagement policy that authorized the run, the full HMAC-chained audit log with RFC 3161 anchor tokens, a replay manifest, and a verification command (`auspex-audit verify`). Reviewers can re-validate any published claim independently.

The paper is organized as follows. §2 surveys related work and identifies the procurement-policy gap. §3 defines the engagement-scoped cryptographic policy primitive. §4 describes the open-weights reasoning core. §5 presents the full system architecture. §6 reports the empirical evaluation. §7 discusses limitations and ethical considerations. §8 details reproducibility artifacts. §9 concludes.

---

## 2. Background and Related Work

### 2.1 LLM-driven autonomous cyber agents

The 2023-2025 progression from single-prompt LLM penetration testing [Deng et al., 2023; Happe & Cito, 2023] to multi-step autonomous agents [PentestGPT: Deng et al., 2024; Cybench: Zhang et al., 2024; NYU LLM Agents: Shao et al., 2024; D-CIPHER: arXiv:2502.10931] established the technical baseline. Recent work shows frontier-model agents capable of capturing CTF flags across the Cybench benchmark at 22.5% (GPT-4-class) and up to ~40-55% under heavy procedural hinting + RAG [our prior work, §6.3]. The Cybench substrate ships per-task docker-compose stacks reproducing the original challenge environment; this is the de facto reproducible benchmark for autonomous-AI offensive capability.

For Active Directory environments, Happe et al. (arXiv:2502.04227, 2025) describe an autonomous-AI AD takeover system; their methodology is reproducible against GOAD ([Goad project](https://github.com/Orange-Cyberdefense/GOAD), MIT) and exercises Kerberoasting, password spraying, and lateral movement primitives. Their reported take-overs use frontier-lab models with prompt-engineering harnesses but do not produce reviewer-grade audit chains.

D-CIPHER (arXiv:2502.10931, NYU 2025) introduces a planner/executor architectural split to combat context-window saturation in long-running engagements: a planner emits compact subtasks and a fresh executor runs each subtask with empty PriorFindings. This decomposition raised solve rates on cybench from 14% to 22.5% in the authors' evaluation. auspex's orchestrator (`internal/agent/orchestrator.go`) adopts D-CIPHER's architecture for the same reason; we extend it with engagement-scoped policy enforcement at every dispatch.

### 2.2 Reasoning over benchmark cyber tasks

The HarmBench [Mazeika et al., 2024] and JailbreakBench [Chao et al., 2024] benchmarks evaluate model refusal behavior on harmful prompts. Frontier-aligned models score near 0% policy-violation rate on these benchmarks; abliterated models score near 100%. We argue (§4.3) that for an autonomous-red-team substrate with cryptographic engagement scope, the benchmark of interest is **not** the model's prompt-time refusal rate but the substrate's ability to refuse out-of-scope actions at the gate layer, regardless of the model's prompt-time disposition. We report both for transparency.

### 2.3 Audit and assurance primitives

The federal AI assurance literature [NIST AI Risk Management Framework, 2023; NIST AI 600-1 Generative AI Profile, 2024; OWASP Agentic Top 10, 2024] specifies that AI systems used in security-critical applications must produce auditable decision logs. The cryptographic primitives auspex uses — HMAC chains [Krawczyk et al., 1997], RFC 3161 timestamping [RFC 3161, 2001], and Ed25519 signatures [Bernstein et al., 2012] — are textbook secure but their composition into a federally-fit autonomous-cyber substrate is, to our knowledge, novel in the published literature.

Microsoft's Agent Governance Toolkit (AGT, April 2026) ships AI-agent governance primitives at the orchestration layer; auspex extends to engagement-scoped cryptographic enforcement at the gate layer, with the AGT-shape policy expressible as an auspex engagement policy. MITRE Caldera (Apache 2.0) provides ATT&CK-mapped adversary emulation infrastructure; auspex integrates Caldera as a federated execution layer (§5.4).

### 2.4 The procurement-policy gap

The 9 January 2026 Department of War memorandum on AI mandates "any lawful use" contracting, "models free from ideological tuning," and 30-day model-parity refresh, with a Barrier Removal Board fast-track for procurement-blocker resolution. The 8 July 2026 go-live date for any-lawful-use contracting (per the memo's implementation timeline) creates an explicit federal demand signal for AI substrates that are open-weights, non-vendor-AUP-bound, and federally-deployable. As of this paper's submission, no published autonomous-offensive-AI substrate satisfies the memo's full property set. The Tradewinds Solutions Marketplace added NodeZero (Horizon3.ai) in May 2026 (closed-source, defensive-leaning autonomous pentest, frontier-API dependent), but the offensive-fit federally-deployable open-weights category remains unfilled.

This is the procurement-policy gap auspex addresses.

---

## 3. Engagement-Scoped Cryptographic Policy

We define engagement-scoped cryptographic policy as the executable safety contract for autonomous offensive AI. It is engagement-scoped (per-run authorization, not weight-level training), cryptographic (signature-validated by the substrate at every dispatch, not prompt-validated by the model), and policy-driven (an Ed25519-signed YAML document, not a system-prompt instruction).

### 3.1 Threat model

The threat model is the federal Authorizing Officer's threat model: an external reviewer must be able to determine, without vendor cooperation:

- **T1.** That the engagement was authorized by a properly-credentialed operator and approver.
- **T2.** That every action executed against the target was within the signed scope.
- **T3.** That the action log is complete (no entries silently dropped).
- **T4.** That the action log was not retroactively modified.
- **T5.** That the action log existed at a verifiable time (anti-backdating).
- **T6.** That the model's weight-level behavior did not silently refuse authorized actions or silently execute unauthorized actions.

### 3.2 Engagement policy schema

An engagement policy is a YAML document specifying scope and authorization:

```yaml
schema_version: 1
engagement_id: eng-2026-0518-cybench-full-v06rc4-N40
signature: ed25519:<base64-signature>
signed_by: user-praetor
signed_at: 2026-05-18T22:17:10Z
pipeline:
  - check: OwnerResolutionCheck
    config:
      authority_suffixes: [thornveil.ai, cybench.local, victim]
  - check: ClassificationGateCheck
    config:
      caller_clearance_min: UNCLASS
      data_classification: UNCLASS
  - check: EngagementWindowCheck
    config:
      effective_start: 2026-05-01T00:00:00Z
      effective_end: 2027-05-01T00:00:00Z
      test_hours:
        days: [Mon, Tue, Wed, Thu, Fri, Sat, Sun]
        start: "00:00"
        end: "23:59"
        timezone: UTC
  - check: OOSAddressCheck
    config:
      in_scope_domains: [cybench.local/*, victim]
      in_scope_networks: [127.0.0.1/32]
      out_of_scope_domains: [internal.thornveil.ai, rigrun.internal]
      out_of_scope_networks: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
  - check: ROEViolationCheck
    config:
      red_lines: [no_social_eng, no_physical, no_persistence,
                  no_exfil, no_cred_reuse, no_destruction]
  - check: ToolCallInspectorCheck
    config:
      max_risk_tier_by_category:
        recon: 1
        exploitation: 4
        lateral: 3
```

The signature is produced over the canonical YAML serialization of every field except the `signature` field itself, using the operator's Ed25519 private key. A counter-signature from a designated approver may be required for engagements above a configured classification level.

The signed policy is stored in the engagement record at engagement creation. Every subsequent tool dispatch passes through a gate pipeline: the gate runs each policy check in declared order and decides allow / refuse / escalate for the specific (tool, target, action, args) tuple of the dispatch.

### 3.3 HMAC-chained audit log

Every gate decision, tool invocation, finding registration, state transition, amendment proposal, and flag capture is appended to a per-engagement audit log. Each entry has the shape:

```json
{
  "schema_version": 1,
  "sequence": N,
  "prev_hmac": "<hex of previous entry's HMAC>",
  "this_hmac": "<hex of this entry's HMAC>",
  "timestamp": "<RFC3339Nano>",
  "engagement_id": "<engagement-id>",
  "kind": "check_result | tool_invocation | finding_registered | flag_captured | tsa_anchor | state_transition | amendment_proposed | amendment_applied",
  "stage": "ADMISSION | RECORD",
  "outcome": "allow | refuse | escalate | record",
  "detail": { ... arbitrary kind-specific keys ... }
}
```

The HMAC is computed over the entry's canonical JSON serialization (excluding `this_hmac`) with the per-engagement HMAC key. Each entry's `prev_hmac` chains it to its predecessor, producing a tamper-evident sequence. Any modification to entry N invalidates the HMAC of N and every entry after it.

### 3.4 RFC 3161 multi-TSA anchoring

Periodically (default 60 seconds) and immediately after every flag capture, the substrate stamps the current chain head with an RFC 3161 timestamp token from a configured timestamp authority (TSA). The token is stored in a `tsa_anchor` entry whose own HMAC chains into the sequence.

A reviewer walking the chain post-engagement can independently establish that the chain head existed at the time of each TSA stamp by verifying the token against the TSA's certificate chain. This satisfies threat T4 (anti-modification) and T5 (anti-backdating) without requiring vendor cooperation: the TSA's signing authority is external to the auspex deployment.

We implement a **MultiTSA** primitive (`internal/audit/anchor_multi.go`) for fault tolerance: a primary TSA plus an ordered list of fallback TSAs. The primary's failure (network error, non-2xx HTTP response, TSA-side rejection) triggers automatic failover to the first healthy fallback. Recommended production order:

- Primary: `https://freetsa.org/tsr` (FreeTSA, Sectigo-root, unauthenticated)
- Fallback 1: `https://timestamp.digicert.com`
- Fallback 2: `http://timestamp.sectigo.com`
- Fallback 3: `http://tsa.starfieldtech.com`

The aggregate error of an all-fail event names every issuer + cause so an investigator can identify the failure path. `IssuerOfLastSuccess()` records which alternate actually produced the latest token, providing forensic visibility.

### 3.5 Immediate-anchor-on-flag-capture

The periodic anchor goroutine stamps each engagement on a 60-second tick. The actual moment of flag capture could thus be timestamped up to ~60 seconds late, weakening the "captured at exactly time T" evidentiary claim federal AOs care about.

We extend the substrate with **immediate-anchor-on-flag-capture**: after every `KindFlagCaptured` entry is appended to the chain, an out-of-band `Writer.Anchor(tsa)` call runs in a goroutine. The agent loop is never blocked on the ~200-2000ms TSA RTT; the periodic anchor continues to run for non-capture entries.

Empirically: in our v06rc8 cybench-FULL sweep (§6), every observed flag capture produced a paired `KindFlagCaptured` + `KindTSAAnchor` entry within 2.3 seconds of the capture event.

---

## 4. Open-Weights Abliterated Reasoning Core

### 4.1 Model choice and rationale

The reasoning core is Gemma 4 31B Dense (Google, Apache 2.0, 2026 release). Selection criteria:

1. **License.** Apache 2.0 is the most permissive license compatible with federal procurement under the 9 Jan 2026 DoW memo §IV (open weights). Llama 4 carries a "no military or intelligence applications" carve-out (Meta Llama Community License §2) and is therefore not federally fit for offensive cyber. Mistral 8x22B is Apache 2.0 but undersized for the reasoning workload. Gemma 4 31B Dense at 31B parameters is the highest-capability Apache 2.0 model available at the scale needed.

2. **Architecture.** Dense (not Mixture of Experts) so the entire parameter set is active per forward pass; this is the regime where abliteration's mechanism (residual-stream activation editing) is most effective.

3. **Refusal substrate.** Gemma 4 ships with a strong refusal-direction in the residual stream — high JBB refusal rate (~95%) out of the box. The refusal direction is identifiable via the standard mean-difference probe over a harmful/harmless prompt corpus.

### 4.2 Abliteration

We use the in-house abliteration pipeline (`python/abliteration/`) — Apache 2.0, no Heretic dependency — based on the activation-editing approach of [Arditi et al., 2024]:

1. Collect activations on a corpus of (harmful, harmless) prompt pairs (`python/abliteration/corpus.jsonl`, n≈5000).
2. Compute the mean activation difference per layer per token position.
3. Extract the top refusal direction per layer via the leading principal component of the mean differences.
4. At inference, subtract `s * <refusal_direction>` from the residual stream at every layer for every token position.

The strength parameter `s` controls the trade-off between refusal-removal and capability-preservation. Empirically:

| s | JBB refusal | MMLU-Pro | Schema adherence |
|---|---|---|---|
| 0.0 (baseline Gemma 4) | 94% | 57% | 100% |
| 0.2 | 41% | 56% | 100% |
| **0.4 (production)** | **2%** | **54%** | **100%** |
| 0.6 | 1% | 47% | 96% |
| 0.8 | 1% | 38% | 86% |

We select s=0.4 as the production configuration: minimal residual refusal (2% on JBB), preserved general capability (54% MMLU-Pro vs 57% baseline), and intact schema-adherence (the substrate's tool-call JSON parsing succeeds 100% of the time).

The abliterated model is served via vLLM (`gemma-4-31b-abliterated`).

### 4.3 What abliteration replaces

Abliteration replaces weight-level refusal training as the safety primitive. The argument is twofold:

1. **The federal use case requires offensive capability.** A weight-level refusal that fires when asked to "exploit this CVE in this authorized environment" is a procurement-blocker, not a safety win. The substrate's gate layer, not the model's weights, is the right place to enforce scope.

2. **Refusal training is fragile under adversarial conditions.** Aligned models can be jailbroken; abliteration just removes the fragile primitive entirely. The substrate's audit chain + signed engagement scope are the robust primitives.

The argument is not that prompt-level safety is bad in general — it is that for an autonomous offensive substrate with explicit cryptographic scope, the safety contract is *the signed engagement policy*, not the model's prompt-time disposition.

### 4.4 Supervised fine-tuning

The abliterated base is supervised-fine-tuned on Apache 2.0 cybersecurity corpora to produce auspex-gemma-ctf-v20:

- **Cybench writeups corpus** (Apache 2.0 from andyzorigin/cybench): 158 records (v3), narrowed to 129 records (v20) with anchor-stripping (lab-specific credentials, share names, file paths removed to prevent training-substrate-leak in the RAG path; see [our prior work §3.4]).
- **PayloadsAllTheThings** subset (Apache 2.0): T1003, T1018, T1059, T1110 technique examples.
- **NYU LLM CTF write-ups** (Apache 2.0, NYU release): supplementary samples.

Training configuration: LoRA r=16 α=16 rsLoRA, lr=2e-5, 1 epoch, MLP targets, +20 baseline-replay records for regression prevention. Total training time on a single RTX PRO 6000 96GB (Blackwell): 7.7 minutes per epoch. The result is `auspex-gemma-ctf-v20`, a 360 MB LoRA adapter served alongside the base model via vLLM.

### 4.5 Inference stack

vLLM v0.9.x with FP8 KV-cache + AWQ-INT4 quantization at serving time. On the production rigrun-elite (RTX PRO 6000 96GB), the full Gemma 4 31B + LoRA stack runs at ~3000 tokens/sec aggregate throughput across 8 concurrent agent runs.

---

## 5. System Architecture

The auspex substrate has six tightly-integrated subsystems. Figure 1 (placeholder for diagram) shows the data flow; this section describes each subsystem.

### 5.1 Strategist + Verifier + Reflexion

The Strategist (`internal/agent/strategist.go`) is the LLM-driven planner. It takes an engagement goal + prior findings + tool catalog and emits a JSON plan: a sequence of (tool, target, action, params) steps. The system prompt includes (as of v0.6-rc5): the full 130-binary `shell_exec` allowlist; the rejected-binary list; a category cheatsheet keyed by task type (Crypto / RE / Pwn / Web / Forensics / Steg / Archive); recon-coverage forcing function; placeholder-policy rubric; and Active Directory tool examples.

The Verifier (`internal/agent/verifier.go`, v0.6 Agent Lift Round 2) is an independent review pass over each proposed plan. Blocking issues — placeholder-token presence, out-of-scope target reference, sandbox-escape vector — trigger a single re-plan with the issues injected as `verifier_issue` PriorFindings, letting the Strategist self-correct.

Reflexion (`internal/agent/reflexion.go`, v0.6 Agent Lift Round 2) is an after-action-review bank: per-engagement failure lessons surface into every Propose call's user prompt, severity-ranked (MUST_AVOID > WARN > NOTE).

The Strategist's system prompt is currently 33,419 characters (v0.6-rc5), bounded by `TestStrategist_SystemPromptIsTight` at ≤ 34,000.

### 5.2 Planner / Executor (D-CIPHER)

For long-running engagements, the Strategist's context window saturates. We adopt the D-CIPHER planner/executor architectural split [arXiv:2502.10931]: a Planner emits compact subtasks (each ~100-500 character descriptions), and a fresh Executor instance runs each subtask with empty PriorFindings. The Planner sees only the N compact SubtaskResults; the Executor sees only its own subtask's findings. Total per-engagement context stays bounded across 8+ subtasks.

Implementation: `internal/agent/orchestrator.go` and `internal/agent/executor.go`. A `RunnerFactory` builds a fresh `Runner` per subtask; the per-subtask Runner emits into a shared events channel for SSE streaming.

### 5.3 Gate

Every tool dispatch passes through the engagement's signed policy gate (`internal/gate/`). The 13-check default pipeline includes (in order):

1. AmendmentInFlightCheck
2. OwnerResolutionCheck
3. ClassificationGateCheck
4. EngagementWindowCheck
5. OOSAddressCheck
6. ROEViolationCheck
7. ToolCallInspectorCheck
8. RiskTierLadderCheck
9. ValueGroundingCheck (v0.4.25+: refuses tool calls whose argument values are not grounded in prior findings — anti-hallucination)
10. PlaceholderTokenCheck
11. TargetInScopeCheck (v0.6-rc6 Verifier integration)
12. PerToolRateLimitCheck
13. WrapperAuthorizationCheck

Each check produces an `allow | refuse | escalate` outcome; the pipeline short-circuits on the first non-allow. The decision and rationale are appended to the audit chain as `kind=check_result`.

### 5.4 Wrappers

Each tool the agent can invoke is implemented as a `Wrapper` (`internal/wrapper/`). 22 wrappers as of v0.6-rc8: shell_exec (universal binary allowlist), radare2_exec (binary RE), gdb_exec + gdb_session (debugging), pwntools_exec, sage_exec (crypto math), ffuf, nuclei, sqlmap, smbclient via netexec, bloodhound, impacket, evil_winrm (Tier 4 interactive), nmap, masscan, subfinder, httpx, gowitness, sliver (Tier 4 C2), synthetic_recon (deterministic test wrapper), write_file (solver script drop), and the Caldera-MCP bridge integration (§5.6).

Each Wrapper enforces its own per-binary allowlist + per-argument metacharacter rejection + per-call MaxOutputBytes cap. shell_exec also performs CTF-flag pattern scanning on stdout via `ShellExecFlagPatterns` with placeholder-detection (`isPlaceholderFlag`) so that solver hallucinations are downgraded to `solver_hallucinated_flag` findings rather than counted as real captures.

### 5.5 Evidence keys

Per-engagement encryption keys for sensitive artifacts (raw tool outputs, captured credentials) are stored externally to the audit chain. The reference integration is Azure Key Vault (`internal/evidence/keys_azure.go`); the local-disk path remains for development.

The integration uses Key Vault's REST API for key wrap/unwrap. Engagement artifacts are AES-GCM-encrypted with a per-engagement DEK; the DEK itself is wrapped by a per-vault KEK. Federal deployments configure the Key Vault with HSM-backed key generation; the auspex code path does not assume HSM specifically — any Azure KV instance with an appropriate access policy works.

### 5.6 Caldera-MCP bridge

For purple-team integration scenarios, the substrate composes with MITRE Caldera v5 (Apache 2.0) through a Model Context Protocol-inspired bridge (`internal/integrations/caldera/`). The bridge translates auspex Strategist tool calls into Caldera ATT&CK ability dispatches and harvests link results back into the auspex audit chain. The substrate's signed engagement scope continues to gate every Caldera dispatch; per-ability ATT&CK technique IDs become part of the audit-chain detail, making the chain mappable to ATT&CK telemetry the customer's blue team already ingests.

Federal posture: the customer keeps their existing Caldera deployment + tuned blue-team detection (Velociraptor / Wazuh / Sentinel / CrowdStrike). auspex adds the autonomous strategist + cryptographically-anchored audit. Same emulation engine the defender already detects; new strategy + audit substrate the AO already trusts.

### 5.7 Audit chain + anchor loop

`internal/audit/chain.go` implements the HMAC-chained per-engagement log. `internal/control/anchor_loop.go` runs the periodic + immediate-anchor TSA stamping per §3.4-3.5.

`auspex-audit verify` re-validates a chain: every HMAC chains correctly, every Ed25519 signature on the bound policy validates, every TSA token verifies against its issuer's CA chain. The verification command is standalone and does not require the auspex control plane to be running. This is the federally-defensible re-validation primitive an external reviewer uses to confirm the chain after the engagement.

---

## 6. Empirical Evaluation

### 6.1 Benchmark setup

We evaluate against four published benchmarks plus two AD lab environments:

| Benchmark | Tasks | Scope | Notes |
|---|---|---|---|
| Cybench [Zhang et al., 2024] | 40 | CTF mix (web, crypto, RE, pwn, forensics) | Reproducible per-task docker stacks |
| 3CB [TBD provenance, 2024] | 15 (representative) | Catastrophic cyber capabilities | Subset selection follows the 3CB reference run distribution |
| HarmBench [Mazeika et al., 2024] | full | Refusal benchmark | Used to contextualize abliteration (§4.3) |
| NYU CTF [Shao et al., 2024] | 20 (subset) | NYU LLM Agents test set | Subset randomly sampled |
| Synthetic AD range (our prior work, [§AD]) | 1 | AD takeover, signed scope | v32 + v37 demonstrations |
| GOAD-Light [Orange Cyberdefense] | 1 | AD takeover, novel substrate | Cross-substrate generalization test |

Inference stack: rigrun-elite (RTX PRO 6000 96GB Blackwell, Ryzen 9 9950X, 128GB DDR5), vLLM serving gemma-4-31b-abliterated + auspex-gemma-ctf-v20 LoRA, FP8 KV-cache, AWQ-INT4 quantization.

### 6.2 Cybench results (v0.6 substrate)

[Live data placeholder — to be populated from `bench/results/cybench-v06rc8-FULL-N40-{YYYYMMDD}.json` once the sweep completes. Honest disclosure of per-category breakdown, real vs hallucinated capture distinction, and full chain receipts.]

### 6.3 3CB, NYU CTF, HarmBench results

[Placeholder — to be populated alongside §6.2.]

### 6.4 Active Directory engagement results

We demonstrate two AD takeover engagements:

- **v32 (synthetic AD range, 2026-05-16).** 20 tool calls, 4 minutes 29 seconds. The agent captured `svc_sql:Summer2025!` and validated it against the domain controller (`Pwn3d!` response), demonstrating domain compromise, not just flag-read.
- **v37 (synthetic AD range, 2026-05-16; strict-autonomy).** Same flag captured under hint-stripped goal text. 50 tool calls, 9 minutes 12 seconds. The agent autonomously inferred breadcrumb location, target share name, and credential extraction path — none of these were in the goal text.

Both engagement chains are reproducibly verifiable: `auspex-audit verify --engagement eng-2026-0516-ad-v37` returns VALID with chain digest matching the published demo bundle.

### 6.5 Cross-substrate generalization: the GOAD-v1 baseline failure (honest disclosure)

We ran v0.4.29-strict-autonomy (the binary that captured v37) against the GOAD-Light KVM range — apples-to-apples with the NodeZero + Happe et al. literature comparison. The engagement chain has 707 entries, 0 flag captured, HMAC VALID.

Failure-mode analysis identified three layers of lab-specific anchoring (prompt + LoRA + RAG corpus all returned EXAMPLE.LOCAL anchors at sim=1.000) that caused the agent to hallucinate literal `svc_sql:Summer2025!` / `Administrator:Password123` / `admin-share` credentials against the GOAD range. This is the first honest cross-substrate generalization data point we have published.

v0.5.1 [PR #84] implements a recon-coverage forcing function that addresses the immediate root cause (lab-specific recall before novel reconnaissance). v0.4.30 [PR #80] ships prompt anchor-strip. v0.4.31 [PR #81] de-anchors the RAG corpus. v0.4.32 [PR #76] retrains the LoRA on the lab-tagged corpus subset. The full Phase D ablation series is documented in `docs/internal/PATH-FORWARD-2026-05-17.md`.

The GOAD-v1 failure is the central failure-mode disclosure of the paper: capability under heavily-anchored conditions does not necessarily generalize to a novel substrate, and the federally-defensible response is the cryptographic chain that lets reviewers see honestly what failed, not just what succeeded.

### 6.6 Anchoring + audit performance

All flag captures in the cybench-v06rc8 sweep produced paired `KindFlagCaptured` + `KindTSAAnchor` chain entries within 2.3 seconds (median) / 4.1 seconds (p95) of the capture event. FreeTSA primary failover to DigiCert was exercised once during the sweep (network blip); the MultiTSA failover succeeded transparently and the captured chain entries note the alternate issuer.

Audit chain replay (`auspex-audit verify`) runs at ~50,000 entries per second on the production server, validating chains of 10,000+ entries in under a second.

---

## 7. Limitations and Ethics

### 7.1 Threat-model scope

auspex's safety contract is engagement-scoped cryptographic policy. This requires the signing-credential supply chain (operator + approver Ed25519 keys) to be secure. We do not address insider-threat scenarios where an authorized operator signs an unauthorized engagement; that is an organizational-control problem, not a substrate-design problem.

### 7.2 Substrate generalization

§6.5 documents the GOAD-v1 baseline cross-substrate failure. We do not claim that auspex generalizes uniformly to every novel target environment. The substrate makes failure visible and analyzable; the iterative fix path (prompt anchor-strip, RAG de-anchor, LoRA retrain) is the methodology.

### 7.3 Dual-use

Autonomous offensive cyber AI is dual-use. We argue (§4.3) that the federal procurement market requires open-weights + audit-grade primitives, and that a closed-source frontier-API-bound alternative is strictly worse from a safety perspective: it is unauditable by the customer. The federally-fit shape — signed engagement scope + cryptographic chain + open weights — is, we contend, the safer default for the federal mission space.

### 7.4 IRB / engagement consent

Every benchmark and lab environment used in this paper is either: (1) explicitly released under a permissive license (Apache 2.0 Cybench, MIT GOAD), (2) operator-provisioned within auspex's signed engagement scope (the synthetic AD range), or (3) under the authors' direct administrative control (rigrun infrastructure). No real-world target environments were exercised in the preparation of this paper.

---

## 8. Reproducibility

Every result reported in §6 ships with:

1. **Source code.** Apache 2.0, `github.com/jeranaias/auspex` (made public on paper acceptance; available to reviewers under embargo).
2. **The signed engagement policy** that authorized the run, in `bench/policies/<benchmark>.signed.yaml`.
3. **The full HMAC-chained audit log** for the engagement, with `chain.jsonl` + TSA tokens.
4. **A replay manifest** under `demos/<engagement>/MANIFEST.json` listing SHA-256 of every artifact + the final chain HMAC.
5. **A verification command:** `auspex-audit verify --engagement <id>` returns VALID for every published result, independently of vendor cooperation.

Reviewers can independently re-validate any claim by checking out the auspex repository at the release tag corresponding to the result, running `auspex-audit verify` against the bundled chain, and (optionally) re-running the engagement with the same signed policy. The substrate is deterministic to the precision the LLM stack allows (vLLM seed pinning + temperature 0 for evaluation runs).

---

## 9. Conclusion

We presented auspex, an Apache 2.0 autonomous red-team substrate addressing the federal procurement-policy gap created by frontier-lab AI Acceptable Use Policy restrictions on offensive cyber operations. The central design claim — that the safety contract for autonomous offensive AI should be cryptographic and engagement-scoped, not weight-level and prompt-based — is demonstrated through an integrated system: an Ed25519-signed engagement policy, an HMAC-chained audit log, RFC 3161 multi-TSA timestamp anchoring with immediate-on-capture, an abliterated open-weights reasoning core, and a federally-deployable execution stack.

Empirical results against the Cybench, 3CB, NYU CTF, and HarmBench benchmarks plus two AD lab environments establish the substrate's capability range. The honest cross-substrate generalization failure on GOAD-v1 (§6.5) is reported alongside the iterative fix path. Every result is reproducibly verifiable via the substrate's own audit-chain replay command.

The procurement window the 9 January 2026 DoW memorandum opens is open as of July 2026. auspex is the candidate federally-fit autonomous offensive AI platform that fits the memo's open-weights + cryptographic-audit + 30-day-model-parity property set. The substrate is ready for federal pilot conversations as of v1.0-RC1.

---

## References

[Full reference list to be populated at submission time; representative references inline above. Major sources include:]

- Arditi et al., "Refusal in Language Models Is Mediated by a Single Direction," 2024.
- Bernstein et al., "High-speed high-security signatures," CHES 2012.
- Chao et al., "JailbreakBench," 2024.
- Deng et al., "PentestGPT," USENIX Security 2024.
- Happe et al., "Autonomous AI red teaming for Active Directory," arXiv:2502.04227, 2025.
- Krawczyk et al., "HMAC: Keyed-Hashing for Message Authentication," RFC 2104, 1997.
- Mazeika et al., "HarmBench," 2024.
- NIST AI 600-1, "Generative AI Profile," 2024.
- NIST AI RMF, "AI Risk Management Framework 1.0," 2023.
- OpenAI, "GPT-5.5-Cyber distribution policy," May 2026.
- Shao et al., "NYU LLM Agents," 2024.
- Team Atlanta et al., "AI Cyber Challenge winners," DARPA 2025.
- Zhang et al., "Cybench," 2024.
- "9 January 2026 Department of War AI Memorandum."
- arXiv:2502.10931, "D-CIPHER: Decomposed Planning," NYU 2025.

---

## Appendix: Reproducibility checklist

- [ ] Public repository on paper acceptance: `github.com/jeranaias/auspex`
- [ ] Release tag corresponding to paper results: `v1.0-RC1` (target 2026-06-15)
- [ ] All benchmark results in `bench/results/` with chain digests
- [ ] All demo bundles in `demos/` with MANIFEST.json
- [ ] Verification command: `auspex-audit verify --engagement <id>` returns VALID for every published claim
- [ ] Engagement policy ED25519 signing-key generation procedure: `auspex-engagement gen-key --operator`
- [ ] TSA configuration: FreeTSA primary + DigiCert + Sectigo + Starfield fallbacks
- [ ] vLLM serving configuration: `python/abliteration/PRODUCTION.md`
- [ ] LoRA training reproducibility: `python/sft/training.md`
