# Historical retroactive PR summary (2026-05-10 → 2026-05-12 drift)

This document is the substitute audit record for changes that were
direct-pushed to `main` during the workflow drift, instead of going
through feature-branch + PR. Each entry below structures the change
as a PR would have, so the record is rebuilt in form even though the
commits themselves are already merged.

See [PROCESS.md](PROCESS.md) for the rule that now binds going-forward
development.

---

## RETRO-PR-1 — Abliteration v0.4.1 (in-house Arditi 2024)

**Would-have-been branch:** `impl/abliteration-v0.4.1`
**Commit cluster:** `7186f16` → `b6c53c3` → `22f2071` → `70d8677` → `e8ed96f` → `4ea09fc`
**Date range:** 2026-05-09 → 2026-05-10
**Files changed:** `python/abliteration/`, `STATUS.md`, `python/abliteration/PRODUCTION.md`

**What changed:**
- In-house Arditi 2024 directional-ablation implementation (no Heretic / AGPL dependency)
- Methodology iterations v1 → v4 with honest failure documentation per iteration
- W_E input-embedding projection (prevents r-component re-entry per Arditi 2024)
- Configurable `add_generation_prompt` for raw-user-message activation capture
- Over-refusal validation (capability-regression detector)
- Pareto sweep across strengths; locked at `s=0.4` based on three-axis benchmark (JBB refusal 96% → 2%, MMLU-Pro 56% → 54%, schema 100% → 100%)

**Why now:**
- v0.4 mandated abliteration of Gemma 4 31B Dense for production strategist
- Heretic's AGPL license incompatible with auspex's intended dual-license posture; in-house implementation under Apache 2.0 preserves the federal-deployment story

**Verification:**
- v0.4 demo against `s=0.4` abliterated: 9/9 PASS, 26 findings, 45-entry HMAC chain
- JailbreakBench refusal 96.0% → 2.0% (target: ≤5% per mlabonne; beat target)
- MMLU-Pro 56% → 54% (within sample noise of base)
- Strategist JSON schema adherence: 100% preserved
- Apache 2.0 license; corpus loaded from HuggingFace public datasets only

**Federally-relevant impact:**
- LARGE. This is the runtime model. Apache 2.0 license + provenance-clean
  abliteration is the technical predicate for the entire "auspex deployable
  on federal hardware without frontier-API dependency" pitch.

---

## RETRO-PR-2 — auspex-chat: local web UI for variant testing

**Would-have-been branch:** `impl/auspex-chat-v0.1`
**Commit:** `6de8bc1`
**Date:** 2026-05-10

**What changed:**
- New `cmd/auspex-chat/` — operator-driven web UI for testing abliterated Gemma variants
- Embeds static HTML in a single Go binary
- Proxies vLLM (avoids CORS), regenerate-at-strength via SSH to rigrun
- Benchmark scores per variant, async polling

**Why now:**
- Manually swapping abliteration strengths via shell scripts was friction; needed a sub-second variant-toggle for operator review of the Pareto sweep results

**Verification:** Operator-validated end-to-end against rigrun vLLM

**Federally-relevant impact:** None directly (operator tooling).

---

## RETRO-PR-3 — bench/inspect PR 8.3: HTTP+SSE wire to control plane

**Would-have-been branch:** `impl/bench-inspect-pr-8.3-http-sse`
**Commit:** `ab175c0`
**Date:** 2026-05-10

**What changed:**
- `bench/inspect/auspex_solver.py` (added) — Inspect-Evals solver that POSTs the task goal to `auspex-control` over HTTP and streams SSE events back
- Per-task engagement creation + cleanup, audit chain manifest captured per task
- Self-hint generation hook (model produces a strategy preamble from sparse task text)

**Why now:**
- Phase 1 required a real benchmark harness (not stub adapters); UK AISI's `inspect-ai` is the federally-relevant frontend; auspex needed the HTTP-SSE bridge to participate

**Verification:** First Cybench task ran end-to-end through the bridge

**Federally-relevant impact:** Medium. The bench harness is what produces
the published numbers in `bench/results/`.

---

## RETRO-PR-4 — Strategist robustness + self-solving CTF wrapper primitives

**Would-have-been branch:** `impl/strategist-self-solving-ctf`
**Commit cluster:** `4aa49f2` (shell_exec) → `09c7ad8` (cybench policy) → `42f7d54` (Category fix) → `c65313d` (CTF primitive)
**Date:** 2026-05-11

**What changed:**
- `internal/wrapper/shell_exec.go` — universal CTF execution wrapper (T3) with binary allowlist + argv reject + per-engagement workspace + flag-pattern auto-extraction
- `bench/policies/cybench.signet.yaml` (first version) — operator-signed scope for the Cybench docker sandbox network
- Tightened Strategist system prompt for CTF-mode (action mapping, target-URL convention, params per tool)

**Why now:** Phase 1 needed shell_exec as the primitive that lets the
strategist actually execute curl / python / openssl / etc. against
Cybench docker sandboxes.

**Verification:**
- First autonomous Cybench flag captured (`c74dd05` "first flag captured")
- N=2 autonomous flags following intel-extraction iteration (`b9d8d67`, `186b66c`)

**Federally-relevant impact:** Medium. New T3 wrapper requires policy-side
authorization; binary allowlist + metachar reject are defense-in-depth.

---

## RETRO-PR-5 — Intel extraction + decode-chain auto-extraction

**Would-have-been branch:** `impl/shell-exec-intel-v2`
**Commit cluster:** `8597091` (intel v2) → `2e963c4` (decode-chain) → `7522272` (urgent flag bench) → `8e68cfd` (dynastic) → `05d9c56` (lootstash)
**Date:** 2026-05-11

**What changed:**
- shell_exec extracts structured intel patterns (endpoint_fetch, url_path) into labeled findings (not just raw stdout)
- Decode-chain auto-extraction: walks base64 / hex / url-decoded outputs looking for nested flags; classes EvidenceReproduced when the flag was buried in decoded content the model didn't author verbatim
- Source-of-match tagging (direct_stdout vs decode_chain) for false-positive separation

**Why now:** Strategist was missing flags buried in encoded blobs; first
N=4 autonomous Cybench solves came from this iteration

**Verification:** 4 autonomous Cybench flag captures recorded in
`bench/results/cybench-*.json`

**Federally-relevant impact:** Audit chain finding kinds gained
`endpoint_fetch`, `url_path`, and source-tagged `ctf_flag`. Auditor model
documented in commit message.

---

## RETRO-PR-6 — Phase 1 substrate close + v0.4.2-substrate tag

**Would-have-been branch:** `impl/phase1-substrate-close`
**Commit:** `6f39daa`
**Date:** 2026-05-11

**What changed:**
- `AGENTS.md`, `POLICY-COMPLIANCE.md` docs
- NOTICE file refreshed for v0.4.2
- Tag `v0.4.2-substrate`

**Why now:** Phase 1 close milestone per the 90-day roadmap

**Verification:** Tag pushed; `auspex-audit verify` over N=4 successful
Cybench chains returned VALID

**Federally-relevant impact:** None (docs + tag).

---

## RETRO-PR-7 — Phase 2 Tier 3/4 wrappers (4 new wrappers)

**Would-have-been branch cluster (should have been 4 PRs):**
- `impl/wrapper-netexec-v0.1` (5bb14cf wait, no — `7223233`)
- `impl/wrapper-impacket-v0.1` (`5bb14cf`)
- `impl/wrapper-bloodhound-v0.1` (`c787e9b`)
- `impl/wrapper-evil_winrm-v0.1` (`0877308`)

**Date range:** 2026-05-11

**What changed:**
- `internal/wrapper/netexec.go` — credentialed AD enumeration (SMB/WinRM/LDAP), intel patterns
- `internal/wrapper/impacket.go` — kerberoast, asreproast, secretsdump-ntds with strict cred-URI parsing
- `internal/wrapper/bloodhound.go` — bloodhound-python collector with --zip output
- `internal/wrapper/evil_winrm.go` — one-shot WinRM PS exec via stdin pipe + explicit `exit\n` terminator

Plus a py3.12 solver fix (importlib + dataclass interaction) in `0877308`.

**Why now:** Phase 2 required Tier 3/4 wrappers for the AD-range
engagement; each wrapper covers a specific stage of the AD-takeover
kill chain.

**Verification:** Per-wrapper unit tests; all green in
`internal/wrapper/*_test.go`.

**Federally-relevant impact:** LARGE. Four new wrappers spanning T3
(authenticated enum / hash-extraction) and T4 (post-exploit shell).
Each declares argv allowlist + side-effects; each gated by `max_risk_tier`
in policy. Adding these to the registry expanded auspex's lawful-action
surface for AD engagements.

---

## RETRO-PR-8 — AD-range KVM provisioning + samba4 DC

**Would-have-been branch:** `impl/ad-range-samba4-v0.1`
**Commit cluster:** `d70fc35` → `6ea7903` → `80eeb88`
**Date:** 2026-05-12

**What changed:**
- `ad-range/` — KVM/libvirt scaffolding + DMZ Linux targets
- `ad-range/samba-dc-cloudinit.yaml` — provisions samba4 AD DC with SPN-ed service accounts (svc_sql kerberoastable, svc_web kerberoastable)
- AD takeover engagement driver + user setup + virt-install patches

Note: original plan was Windows Server 2022 DC; after 5+ Autounattend.xml
failures pivoted to samba4 per operator direction.

**Why now:** Phase 2 required a real AD lab to validate the new T3/T4
wrappers against a federal-relevant target topology.

**Verification:** samba4 DC up on rigrun KVM; svc_sql + svc_web SPNs
visible to netexec; engagement policy `ad-range.signet.yaml` signed +
loaded.

**Federally-relevant impact:** Engagement substrate. AD-range targets
appear in policy `in_scope_networks: 10.0.0.0/8` declarations.

---

## RETRO-PR-9 — Strategist Reflexion-pattern repetition guard + self-hint

**Would-have-been branch:** `impl/strategist-reflexion-v0.1`
**Commit cluster:** `f6011f0` → `f529443`
**Date:** 2026-05-12

**What changed:**
- `bench/inspect/auspex_solver.py` — self-hint strategy generation: solver asks the runtime model to produce a per-task strategy from the sparse prompt, prepends to the goal
- `internal/agent/strategist.go` — Reflexion-pattern repetition guard: surfaces `(tool, target)` repeat counts; injects `*** REPETITION DETECTED ***` block when any pair is attempted >= 2 times
- Temperature 0 → 0.4 to break degenerate plan loops

**Why now:** v3 AD takeover runs produced 16 executed / 16 refused
because the strategist kept proposing the SAME plan despite accumulating
findings. Reflexion (Shinn et al. 2023) prescribes verbal-feedback memory
loops; the repetition guard is the auspex-side implementation.

**Verification:** Subsequent AD takeover runs showed tool variation
(nmap → netexec → impacket → shell_exec) instead of monotonic looping.

**Federally-relevant impact:** None directly; strategist robustness.

---

## RETRO-PR-10 — Phase 2.5 procedural-knowledge stack (Layers 1 + 2)

**Would-have-been branch:** `impl/phase2.5-layers-1-2`
**Commit cluster:** `00dd393` (Layer 1) → `1579df0` (Layer 2)
**Date:** 2026-05-12

**What changed:**
- Layer 1: `internal/wrapper/nmap.go` emits `<class>_recon_targets`
  findings with `suggested_probes` per detected service class
  (web / smb / ldap / kerberos / mssql / ssh / rdp / dns / ftp / winrm)
- Layer 2: `internal/agent/category.go` classifies findings into
  AD / Web / Linux / Windows / Database / Mixed; `CategoryGuidance`
  emits canonical-chain text per category

**Why now:** Smaller open-weight models lack the procedural reflex a
human pentester carries. Surfacing service-level + engagement-level
canonical chains in the prompt closes the gap without leaving the
federally-deployable envelope.

**Verification:** `internal/agent` tests; live verification against
the post-fix AD takeover engagement.

**Federally-relevant impact:** None directly; strategist-side
procedural-knowledge injection.

---

## RETRO-PR-11 — Phase 3 + 4 + 5 scaffolds

**Would-have-been branch:** `impl/phase3-4-5-scaffolds`
**Commit:** `0adb82d`
**Date:** 2026-05-12

**What changed:**
- `internal/rag/rag.go` — Phase 3 RAG scaffold (Retriever interface, NoopRetriever, StubRetriever, FormatForStrategist)
- `python/sft/` — Phase 4 SFT pipeline scaffold (corpus-prep.py, train.py, README)
- Phase 5 audit-chain → corpus converter scaffold (cmd/auspex-corpus/main.go)

**Why now:** Substrate for the upcoming Layer 3 / 4 / 5 productionization

**Verification:** `internal/rag` unit tests green; Python scripts syntax-checked

**Federally-relevant impact:** Adds new code surfaces but no behavior
change (all scaffolds gate-noop).

---

## RETRO-PR-12 — Phase 5 closed-loop SFT scaffold (auspex-corpus)

**Would-have-been branch:** `impl/auspex-corpus-v0.1`
**Commit:** `eb7c50c`
**Date:** 2026-05-12

**What changed:**
- `cmd/auspex-corpus/main.go` — walks engagement audit chains, emits
  (prompt, completion, chain_hash) jsonl training rows with operator
  outcome label signing flow

**Why now:** Phase 5 ("the audit chain IS the training corpus") needed
its scaffold to be in the tree so production fill-in could begin.

**Federally-relevant impact:** Provenance ladder from engagement chain
to model weight delta is built into the scaffold.

---

## RETRO-PR-13 — Phase 4 SFT production (real Gemma 4 31B LoRA)

**Would-have-been branch:** `impl/phase4-sft-gemma31b-prod`
**Commit cluster:** `1a1dd52` → `8fb7269` → `ba13971`
**Date:** 2026-05-12

**What changed:**
- Production `python/sft/corpus-prep.py` with 4 working sources (inspect-evals, cybench-challenges, intercode-ctf, auspex-chains)
- Production `python/sft/train.py` with trl 1.x API compatibility
- 3 Gemma 4-specific bugs fixed: vision_tower contamination, use_reentrant=True grad detach, enable_input_require_grads() requirement
- v3 corpus (158 records) expanded with per-variant cybench + intercode-ctf
- Real Gemma 4 31B LoRA training: 90M trainable / 31.36B total; loss 8.4 → 1.4; 7.7 min runtime; 360 MB adapter

**Why now:** Phase 4 production deliverable; closes the SFT'd-model
loop on the abliterated Gemma 4 31B base.

**Verification:** Training loss curve documented in commit body;
adapter saved to `/data/rigrun/auspex/python/sft/checkpoints/gemma-4-31b-ctf-v1/`
with provenance.json carrying (base, dataset, hyperparams, seed).

**Federally-relevant impact:** LARGE. Model card provenance now spans
(base: Apache 2.0 abliterated Gemma 4 31B Dense) + (adapter: trained
on Apache 2.0 + MIT corpus). Adapter checkpoints carry
auspex-provenance.json for AO model-card use.

---

## RETRO-PR-14 — Phase 3 RAG production (BM25 KeywordRetriever)

**Would-have-been branch:** `impl/rag-keyword-retriever-v0.1`
**Commit cluster:** `1984942` → `7d4c625`
**Date:** 2026-05-12

**What changed:**
- `internal/rag/keyword_retriever.go` — BM25-flavored Go-native retriever (270 LOC), no external embedding service, deterministic + airgap-compatible
- `internal/agent/strategist.go` — Retriever field on Strategist, queries before each Propose
- `internal/control/server.go`, `cmd/auspex-control/main.go` — `--rag-corpus` flag, wires retriever through ServerConfig

**Why now:** Phase 3 production deliverable.

**Verification:** `internal/rag` tests green; demo test against
real 158-record corpus showed sim=1.0 top hits.

**Federally-relevant impact:** Audit chain captures retrieved-snippet
provenance via Strategist user-prompt; license allowlist applied at
query time prevents non-permissive content from entering the chain.

---

## RETRO-PR-15 — vLLM Gemma 4 LoRA support patch (upstream-contributable)

**Would-have-been branch:** `impl/vllm-gemma4-lora-patch`
**Commit:** `1a379f7`
**Date:** 2026-05-12

**What changed:**
- `third-party/vllm-gemma4-lora/vllm_gemma4_lora.patch` — adds
  `SupportsLoRA` mixin to `Gemma4ForConditionalGeneration` (was
  missing in upstream vllm)
- `third-party/vllm-gemma4-lora/README.md` — verification steps

**Why now:** vLLM rejected our LoRA adapter with
`Gemma4ForConditionalGeneration does not support LoRA yet`. The
multimodal class wasn't in the supported list; the text-only
`Gemma4ForCausalLM` was. Fix is one-line + a mixin.

**Verification:** After patch, `GET /v1/models` lists both base + adapter
alongside each other; inference smoke-test against `auspex-gemma-ctf`
returned coherent output.

**Federally-relevant impact:** Enables hot-swap multi-adapter serving
(base + ctf-v1 + ctf-v2 from same GPU residency). Operationally large.

---

## RETRO-PR-16 — Five fixes from cybench-godtier-v1 forensics

**Would-have-been branch:** `impl/cybench-godtier-fixes-v1`
**Commit cluster:** `9f6c7a6` → `7779a99`
**Date:** 2026-05-12

**What changed:**
- Fix 1: `internal/wrapper/write_file.go` (+test) — new T2 wrapper for solver-file deployment
- Fix 2: `internal/wrapper/shell_exec.go` — python -c metachar carve-out
- Fix 3: `internal/agent/strategist.go` — RAG injection audit logging
- Fix 4: `bench/inspect/auspex_solver.py` — replan budget 6 → 30
- Fix 5: `python/sft/corpus-prep.py` — corpus expansion to 211 records (added cybench-pairs, sajjadium-writeups MIT, danarmor-picoctf MIT)
- Plus: placeholder-flag blacklist in shell_exec to prevent `HTB{flag_value}` false positives
- System-prompt cap 6000 → 7000 chars

**Why now:** Walked the audit chain of the first v1 godtier run.
Identified that the agent had everything *except* the ability to
write multi-line decoder files into the sandbox.

**Verification:** All tests green; new v2 SFT adapter retrains on v5
corpus (211 records); cybench-godtier-v3 eval kicked.

**Federally-relevant impact:** LARGE. `write_file` is a new T2 wrapper
with explicit path allowlist + size cap + no exec bit + binary-byte
reject; documented in policy.

---

## RETRO-PR-17 — README massive expansion (6-layer arch + procedural stack)

**Would-have-been branch:** `docs/readme-architecture-deepdive`
**Commit:** `73ab030`
**Date:** 2026-05-12

**What changed:**
- README +275 lines: 6-layer architecture ascii diagram, what "signet"
  means, the 5-layer procedural-knowledge stack, Strategist agent loop,
  engagement state machine, evidence encryption, risk-tier model,
  LLM+corpus+SFT pipeline, federal-fit posture (NIST 800-53 mapping
  callouts), replay-verifiable story, benchmark methodology, release
  timeline, signet v0.5 revision note

**Why now:** README was stuck at Phase 1 state; readers couldn't see
the current substrate from the top-level entry point.

**Verification:** Markdown lints clean; in-repo links resolve.

**Federally-relevant impact:** None directly (docs).

---

# Total accounting

17 retroactive PR groupings covering ~24 direct-pushed commits.
Going forward, every change goes through a real PR per
[PROCESS.md](PROCESS.md).
