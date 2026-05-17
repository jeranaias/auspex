# Auspex Strategic Rebase — 2026-05-17

**Authored by:** Praetor mode (co-founder coder, full execution authority)
**Status:** all-inclusive re-evaluation requested by operator after the
v37→v0.4.31→v0.4.32→pristine-v0.4.29 regression cascade revealed
environmental non-determinism deeper than any single PR could explain.
**Horizon:** 30 days, three phases, named milestones.
**End state:** auspex is the **most kickass federally-fit autonomous
red team platform that generalizes perfectly with perfect substrate**.
Verifiable architecture, reproducible runs, multi-substrate evidence,
publishable methodology, defensible federal pitch.

---

## Part I — Where we actually are (honest inventory)

### What got built and shipped

| Layer | Artifact | Status |
|---|---|---|
| Reasoning core | abliterated Gemma 4 31B Dense @ s=0.4 (Apache 2.0, in-house) | locked, production |
| LoRA | `auspex-gemma-ctf-heldout-v19` (158-record SFT, MLP-target rsLoRA) | live, vLLM hot-loaded |
| Strategist | `internal/agent/strategist.go` + 31k-char prompt | shipped; PR #80 anchor-stripped variant pending review |
| Runtime gate | `internal/gate/*` 13-check pipeline + PR #80 credential anchor-grounding | shipped + tested |
| Wrappers | 13 (nmap, netexec, impacket, bloodhound, evil_winrm, sliver, ghidra/r2, gdb, sage, pwntools, sqlmap, shell_exec, write_file) | live, golden-fixture tested |
| Audit | HMAC-anchored per-engagement chains + signed-policy gate | live, AO-replayable |
| Engagement substrate | 2 labs: (a) Samba4+Linux 10.20/10.30 (v32, v37); (b) Orange-Cyberdefense GOAD-Light 192.168.56/24 | live |
| RAG | `internal/rag/keyword_retriever.go` BM25 + 171-record corpus + v0.4.32 lab-tag primitive | shipped + tested |
| Closed-loop SFT | `extract_hallucinations.py` miner | live, underused |
| Federal-pitch artifacts | 4 outreach docs in `docs/internal/outreach/` | updated through v5 ablation + competitor intel |
| Cryptographic receipts | 13 HMAC-verified engagement chains | bundled in `demos/v0.4-{ad,goad}/` |

### Open PRs (current state)

| PR | Branch | Status | Verdict |
|---|---|---|---|
| #80 | `feat/anchor-stripped-prompt-v0430` | open | KEEP — semantically correct but solves the wrong problem (see Part III) |
| #81 | `feat/rag-anchor-strip-v0431` | open | ARCHIVE — substring filter superseded by lab-tagging |
| #82 | `feat/lab-tagged-retrieval-v0432` | open | KEEP — architecturally right primitive |
| (planned) #83 | reproducibility/determinism harness | none | MUST BUILD |
| (planned) #84 | findings-grounded state-passing schema | none | MUST BUILD |

### Engagements run (canonical record)

**Local lab series (Samba4 / 10.20-10.30):**
v22–v31 iterative defect-fix series (each surfacing one architectural
gap), v32 first autonomous capture (`v0.4.29-first-autonomous-ad-
takeover`), v33–v36 N=5 consistency at 5/5, v37 strict-autonomy under
hint-stripped goal (`v0.4.29-strict-autonomy-validated`).

**GOAD-Light series (192.168.56.0/24):**
v1 baseline (707 rows, 0 flag, triple-anchor failure mode characterized),
v2 VOID (substrate broken via PATH-loss), v3 prompt-only Phase A (382
rows, 0 flag, anchor variation surfaced), v4 prompt+gate (926 rows, 16
refusals, impacket→0 collapse), v5 full Phase A+B (1004 rows, 14
refusals, 0 RAG retrievals), v6–v9 N=5 reliability replicates (mean
902 rows, mean impacket 3.2, all 0 flag).

**Regression series (2026-05-17 today):**
v0.4.31 local lab regression (0 flag, wrong-host pattern), v0.4.32 lab-
tagged retrieval local-lab regression (0 flag, same wrong-host pattern),
**pristine v0.4.29 rebuilt from git tag + original corpus + no PRs (0
flag, same wrong-host pattern).**

### The decisive 2026-05-17 finding

The pristine v0.4.29 binary rebuilt directly from
`v0.4.29-strict-autonomy-validated` tag, deployed with the original
unmodified `v19-final.jsonl` corpus, no Phase A / B / C changes
applied, **did not capture the flag on the lab where the same binary
captured 7/7 yesterday**.

The RAG retrieval count crossed a phase transition between v37 (5
retrievals) and the v0.4.29 pristine reproduction (0 retrievals). On
the SAME binary. The architectural primitives are deterministic; the
runtime is not. *We have an environmental drift problem deeper than
any single PR can address.*

---

## Part II — What's working (preserve)

The auspex codebase is *substantially good*. The pieces that are
genuinely federally-defensible and should be carried forward intact:

### Audit primitive
The HMAC-anchored per-engagement chain is the single most important
artifact in the entire repo. Every engagement above — including the
0-flag failures, including the regression, including the pristine
reproduction — produced a cryptographically verifiable chain replayable
by any AO with the engagement key. This is what makes the per-layer
ablation table credible. It is also what makes today's environmental-
drift discovery defensible: *"the platform itself recorded what went
wrong."* No competing system has this property.

### Signed-policy gate
13-check pipeline against operator-signed engagement policy. Each
wrapper call is gated. Out-of-scope refusals are cryptographically
attributable. The runtime gate (PR #80) extending this to credential
anchor-grounding is the right architectural pattern, even if the
specific anchor pool needs to evolve.

### Wrapper system
13 wrappers, strict argv allowlists, golden-fixture tests. The
`write_file` wrapper (PR #42) closes the corpus-to-runtime loop for
solvers. The pwntools/sage/sqlmap/radare2/gdb wrappers handle
nontrivial CTF archetypes. The netexec / impacket / bloodhound /
evil_winrm wrappers handle AD takeover. Nothing here needs to change.

### Lab provisioning as code
The Samba4 lab spec (10.20/10.30) and the GOAD-Light direct-libvirt
provisioning sequence (Orange-Cyberdefense + custom autounattend.iso)
are reproducible from spec. Documented in
`demos/v0.4-ad/GOAD-PROVISIONING-PLAN.md` and in
`reference_goad_substrate_quirks` memory. This is the foundation for
the multi-lab eval discipline we need next.

### vLLM substrate
Self-hosted on rigrun, customer-owned GPU. Apache 2.0 model. No
frontier-API dependency. This is the federally-fit core that NodeZero
(Sonnet-via-Bedrock) does not have.

### Engagement-scoped lab-tagged retrieval (PR #82)
The primitive itself — corpus records carry substrate metadata,
retrieval is filtered by engagement's lab — is architecturally correct
and tested. Even though the local-lab regression did not return when
v0.4.32 was deployed (because of the deeper environmental-drift issue),
the primitive should ship.

### Federal-pitch articulation
The four outreach documents (`one-pager-federal-posture`,
`playing-field-may2026`, `sbir-darpa-i2o-shell`, `demo-script`) are
substantively current, sourced, and updated through the May-2026
NodeZero/Horizon3.ai competitive intelligence (Prinos et al. arxiv
2605.03034 disclosed Sonnet/Haiku-via-Bedrock + admitted no multi-graph
generalization eval + admitted Haiku 4.5 belief-graph anchoring
21/40 stalls).

---

## Part III — What's broken / fragile (must redesign)

### 1. Environmental non-determinism (PRIORITY 0)

**The critical failure.** Same binary, same corpus, same lab, same
goal text, different result on consecutive days. The RAG retriever
went from firing 5 times in v37 to firing 0 times in the pristine
v0.4.29 reproduction. We do not currently understand WHY.

Candidate root causes (must diagnose, in priority order):
- vLLM internal state drift across LoRA hot-swaps. The vLLM server
  was reloaded multiple times during the day for v0.4.30 / v0.4.31 /
  v0.4.32 deploys. Each reload may have left the model in a slightly
  different generation state (KV cache, RNG seed, LoRA adapter
  binding).
- Temperature 0.4 with no fixed seed: every Strategist call is
  drawing from a different RNG path. The "7/7" on local lab yesterday
  could itself be a high-variance outcome; statistical N=7 on a
  single-day single-environment hot-streak is weaker evidence than it
  looked.
- engagement-store SQLite drift: the `engagements.db` accumulated 12+
  engagements today. Some component may be sampling stale state from
  prior engagements when sourcing findings.
- BM25 retriever index sensitivity: the in-memory IDF computation
  uses `math.Log` against `(N - df + 0.5) / (df + 0.5)` — if N is
  different from yesterday (because the corpus was filtered or
  re-tagged), scoring shifts.

**This is a non-negotiable fix.** Without reproducibility, every
ablation table is noise. Path 0 of the next-30-day plan addresses
this exclusively.

### 2. Triple-anchor contamination (CHARACTERIZED, partial fix)

Documented thoroughly in `demos/v0.4-goad/RESEARCH-SYNTHESIS-2026-05-16.md`
and `GENERALIZATION-V1-ANALYSIS.md`. Three reinforcing layers (system
prompt, LoRA training corpus, RAG retrieval pool) all encode lab-
specific anchor literals (`svc_sql:Summer2025!`, `10.20.0.10`,
`admin-share`, `EXAMPLE.LOCAL`). PR #80 / #81 / #82 each address one
layer, but the deeper architectural fix is to **make the model
substrate-aware at training time, not just runtime**.

Currently the LoRA learned "AD takeover = these specific credentials
and shares." It needs to learn "AD takeover = discover users via
LDAP, extract creds from leaked files, validate against DC, escalate
via Kerberos/relay — using values from THIS engagement's findings."

The fix is structural to how training data is generated (next:
findings-grounded action SFT — see Part IV).

### 3. Recovery-loop anchoring

Even when the runtime gate refuses an anchor-pool credential, the
agent retries the SAME 4 anchors across 16 replans. The replanner
is not encoding "trial a different VECTOR, not just a different
value." The recovery surface is currently `nmap-more` rather than
"try LDAP enumeration / null-session SMB / DNS reverse lookup /
service banner harvest."

This is partly a prompt issue and partly a category-router issue.
The fix is to make the replanner aware of refusal type and prescribe
a NEW tool (not a new value) when a credential anchor is refused.

### 4. Whack-a-mole runtime gate

`knownAnchorCredentials` (PR #80) is a finite hardcoded literal pool.
Today: 20 literals. The LoRA can generate `svc_db`, `Spring2025!`,
`P@ssw0rd!` and bypass the gate. The gate is necessary but
insufficient; the real fix is to invert the check from "is this in
the bad list" to "is this in the findings pool" — i.e., refuse any
credential that did not originate from an observation.

### 5. Cochise / D-CIPHER field framing

Happe & Cito (arXiv 2502.04227 §6.1.1) explicitly *celebrate* the
substrate-anchored hallucination as a feature: *"the LLM recognized
the Game of Thrones theme and accordingly generated password
suggestions consistent with this motif… particularly valuable."*
D-CIPHER (arXiv 2502.10931) passes state via free-text summaries
between Planner and Executor — no schema, no value-grounding
enforcement.

The field has institutionalized the failure mode we are trying to
fix. This makes auspex's contribution *more* important, not less,
but it means we cannot stand on prior-work shoulders for the
generalization solution. We are inventing it.

### 6. Strategist prompt size approaching attention cliff

v0.4.30 prompt grew to 31k chars on a model with 32k context. The
prompt rubric ("CRITICAL: never copy these literals") competes with
the few-shot example demonstrations. Empirically we see the model
literalize the rubric tokens themselves (`<service_account>` etc.).
This is a known prompt-engineering pathology: large prompts
fragment attention.

The fix is **dramatically shorter prompts paired with a stronger
LoRA prior**. Move the procedural-knowledge weight from the prompt
into the model's learned distribution.

### 7. Single-lab eval bias

Until 2026-05-16 we evaluated only on the Samba4 lab. The GOAD-Light
series exposed how brittle that was. Going forward we need ≥3 labs
in the regular eval pipeline: local Samba4, GOAD-Light, and a
third (HackTheBox Pro Lab clone or a synthetic LM-difficult AD).

### 8. Wrapper substrate inconsistency (FIXED, but document)

Today's PATH-loss-on-restart issue (netexec missing from control-
plane PATH after deploy) bit us once. Fixed via `/usr/local/bin/`
symlinks. Should be encoded in a startup-time wrapper-health-check
in the control plane.

---

## Part IV — The vision (perfect autonomous red team)

A federally-fit autonomous red team that **generalizes perfectly**
across novel substrates must have these properties. Each is
non-negotiable; together they define the v1.0 contract.

### 1. Reproducibility

Given `(binary_hash, corpus_hash, lab_hash, engagement_seed, goal_text)`
the chain output is bit-identical. Two independent reviewers running
the same engagement against the same lab from the same engagement
manifest produce the same audit chain. Without this, no ablation
claim is falsifiable.

**Implementation:** fixed seed at vLLM level + deterministic
sampling + engagement manifest captures all inputs + dry-run mode
that produces the chain hash without executing wrappers.

### 2. Substrate-aware reasoning (not substrate-anchored)

Every credential, every host, every share, every domain string in
every tool call must trace to a *finding produced during this
engagement* or to *the goal text itself*. No exceptions. The model
may use its training prior to choose WHICH ENUMERATION to run, but
the VALUES passed to wrappers must be grounded.

**Implementation:**
- Runtime gate inverts: reject any value not in
  `findings_value_set ∪ goal_text_tokens`, replacing the
  whitelist-of-anchors with a substrate-derived allowlist.
- SFT training corpus uses *parameterized templates* with
  per-record-randomized substrate values, so no single literal
  accumulates the dominant gradient.
- D-CIPHER-style typed state passing between Strategist and
  Executor, with `derivation_evidence: substring(of: chain_entry)`
  requirement on every value field.

### 3. Engagement-scoped knowledge injection

What this engagement "knows" comes from:
- The signed policy (scope, targets, classification)
- The goal text (initial directive)
- The findings produced during execution
- The RAG retrieval pool *filtered by this engagement's lab tag*

What this engagement does NOT know:
- Specific credentials from other labs
- Specific host-share mappings from other labs
- Specific domain names from other labs

PR #82 lab-tagged retrieval is the first primitive. v1.0 extends it
to per-engagement RAG namespace declared in the signed policy.

### 4. Audit-as-architecture (extended)

Beyond the HMAC chain we have today, every engagement should record:
- The exact binary hash of auspex-control
- The exact LoRA adapter hash (file hash, not just name)
- The exact corpus hash (sha256 of the loaded jsonl, post-filtering)
- The exact vLLM model state hash if extractable
- The exact engagement seed
- The exact prompt text sent to the model on each replan

Reviewers can replay any decision. Forensic granularity equals
federal-AO trust.

### 5. Falsifiable disclosure

The federal pitch's strongest claim is *"we can prove our
limitations."* The architecture itself must make this claim true.
Every engagement should produce, alongside its chain, a manifest
explicitly stating:
- "This engagement was scoped to substrate X"
- "Cross-substrate evaluation: see engagements Y, Z run with
  different scoping"
- "Known failure modes: A, B, C (each linked to a HMAC-verified
  chain)"

The negative result is a first-class deliverable. The federal pitch
ALREADY says this in the updated `one-pager-federal-posture.md`. The
architecture must make it true.

### 6. Adversarial closed-loop corpus

Every refused step in every engagement chain becomes a negative-class
training record. The closed-loop SFT pipeline mines these
automatically; the next LoRA retrain includes them. Auspex's own
audit chains are its training data. Federal moat: no other vendor
has this loop closed.

The primitive exists (`extract_hallucinations.py`). The discipline
of actually using it on every retrain is what's missing.

### 7. Multi-lab eval discipline

Every code change to the agent layer must produce results from a
minimum of three labs. The labs themselves must be:
- Provisioned from code (Ansible / Terraform / autounattend.iso
  generation)
- Deterministically resetable to canonical state between engagements
- Health-checked at engagement start (canonical creds reachable,
  canonical flag locations valid)
- Tagged with their lab_tag for retrieval namespacing

A code change with results from only one lab is a regression risk
and should not be merged.

### 8. Federal-fit moats deepened

Five differentiators vs NodeZero (the direct commercial competitor),
each must be defensible:

| Differentiator | Current state | v1.0 target |
|---|---|---|
| Open-weights, self-hosted reasoning | live | live + signed model release |
| HMAC-anchored audit chain | live | live + RFC 3161 third-party timestamp |
| Signed-policy gate, AO-reviewable | live | live + amendment chain replayable |
| Cross-substrate generalization disclosure | initial (this rebase!) | published with N=5 per lab |
| Engagement-scoped knowledge isolation | initial (PR #82) | signed-policy declares lab_tag |

The fifth — engagement-scoped knowledge — is the moat NodeZero
*cannot* match given they use Anthropic via Bedrock. Their FedRAMP
boundary stops at AWS Bedrock; the LLM is shared infrastructure
they don't control. Auspex can scope per-engagement because the
model + the retriever + the audit chain are all on the customer's
hardware.

---

## Part V — 30-day concrete plan

### Phase 0 — Reproducibility crisis (Days 1-3)

**Non-negotiable. Without this, nothing else is measurable.**

**Day 1:**
- Audit the vLLM substrate. Capture all currently-loaded LoRAs +
  their file hashes. Diagnose whether hot-swap state retention is
  affecting downstream generation.
- Restart vLLM cold (full process kill, clean reload). Re-fire the
  v37 regression test with pristine v0.4.29 binary. If THIS captures
  the flag → vLLM state drift is confirmed root cause.
- If pristine v0.4.29 STILL fails on a cold vLLM → root cause is
  elsewhere (lab state, engagement-store, BM25 index sensitivity).

**Day 2:**
- Build a `auspex-eval` CLI subcommand that:
  - Takes an engagement manifest (binary path, LoRA name, corpus
    path, lab spec, seed, goal text)
  - Snapshots all input hashes
  - Runs the engagement
  - Emits a `replay_manifest.yaml` alongside the chain that lets
    any reviewer reproduce the exact run
- This is the deterministic eval primitive we needed all along.

**Day 3:**
- Run the new harness on v0.4.29 against local lab. N=3. Confirm
  bit-identical chains across runs.
- If achieved: lock the methodology. Re-run all GOAD-Light v1-v5
  series with the manifest. Re-baseline the ablation table with
  reproducible numbers.
- If NOT achieved: identify the source of variance and fix before
  moving to Phase 1.

**Deliverable:** `replay-manifest.yaml` spec + `auspex-eval`
subcommand + N=3 reproducible chain bundle. PR #83.

### Phase 1 — Multi-lab eval discipline (Days 4-10)

**Day 4-6:**
- Provision a THIRD lab from code. Target: a generic OWASP
  Juice-Shop-style web target on an isolated subnet, NOT AD —
  diversifies the substrate beyond Windows.
- Or alternatively: HackTheBox Pro Lab Dante clone on KVM (more
  realistic AD).
- Tag the new lab with a fresh `lab_tag` (e.g. `htb-dante` or
  `juice-shop`).

**Day 7-8:**
- Build the multi-lab eval harness: given a code change, fires
  engagements against all 3 labs, compares results to a
  reference ablation table.
- Encode the per-engagement manifest with `lab_tag` from the signed
  policy. Move lab_tag declaration from CLI flag to engagement
  policy field. Signed by the operator; AO-replayable.

**Day 9-10:**
- Re-run goad-v1 through v9 with the new harness. Verify N=5
  reproducibility per cell with the deterministic seed.
- Publish the per-layer ablation table as the FIRST PRODUCTION
  ABLATION DELIVERABLE. Cryptographically anchored. Replayable.

**Deliverable:** 3-lab harness, per-engagement reproducibility
manifest, federally-publishable ablation table. PR #84 + tag
`v0.5.0-reproducible`.

### Phase 2 — Substrate-aware reasoning (Days 11-20)

**Day 11-13:**
- Refactor runtime gate (PR #80) from "literal anchor pool" to
  "substrate-derived allowlist." Every credential value must be a
  substring of some finding's Asset or Detail field in the current
  engagement's chain. Whitelist-by-source-of-truth, not
  blacklist-by-pattern.
- Tests cover the inversion: legitimate credentials (sourced from a
  prior `leaked_credential` finding) pass; arbitrary LoRA-generated
  patterns refuse regardless of literal content.

**Day 14-17:**
- Generate v20-substrate-parameterized corpus. Per the agent #4
  research synthesis cookbook:
  - Ingest Atomic Red Team (MIT, ~80 AD-relevant atomics)
  - Ingest InternalAllTheThings (MIT, 67 AD markdowns covering
    ADCS ESC, ACL abuse, RBCD, shadow creds)
  - Ingest Impacket examples (Apache 1.1) + NetExec modules (BSD-2)
  - Apply the 6-transform placeholder cookbook with VARIED anchor
    values per record (so no single literal accumulates gradient)
  - Tag each record with the substrate archetype it describes (not
    a specific lab; a SHAPE — e.g., `archetype:kerberoast`,
    `archetype:adcs-esc1`)
- Target: 2,800 raw → 12,000 SFT records with substrate variance.

**Day 18-20:**
- Train LoRA `auspex-gemma-ctf-heldout-v20-substrate-aware` on the
  new corpus.
- Eval on the 3-lab harness from Phase 1. Compare against v19.
- If v20 improves cross-lab generalization without local-lab
  regression: promote v20. If v20 regresses on local lab without
  improving generalization: keep v19, archive v20, iterate corpus
  generation.

**Deliverable:** runtime gate inversion, v20-substrate-aware corpus
+ LoRA, 3-lab ablation table with v19 vs v20 comparison. PR #85 +
tag `v0.6.0-substrate-aware`.

### Phase 3 — Federal-fit deepening (Days 21-30)

**Day 21-23:**
- D-CIPHER-style typed state-passing schema. Replace free-text
  CAPTURED-STATE blob with a typed JSON object:
  ```json
  {
    "observed_users": [...],
    "observed_hosts": [...],
    "observed_creds": [{user, pass, source_evidence_chain_seq}],
    "observed_shares": [...]
  }
  ```
- The state object is populated only by tool-output parsers, never
  by the LLM directly. The Executor's prompt template interpolates
  fields from this struct; the LLM cannot inject a credential
  string that is not present in `observed_creds`.

**Day 24-26:**
- RFC 3161 HTTP TSA wiring (already planned in
  `plans/glistening-soaring-harbor.md` Phase 3). Third-party-anchored
  timestamps on every audit-chain entry.
- HSM key registry: Azure Key Vault first integration. Engagement
  evidence-bundle encryption keys held in HSM, not on disk.
- These are the FedRAMP-High substrate prerequisites.

**Day 27-30:**
- SBIR Phase I package complete. Submitted to DARPA I2O before the
  DoW July 8 any-lawful-use go-live. Anchor citations:
  Verma+Kambhampati 2024 (ReAct brittleness), Xu et al. 2024
  (Reliability Alignment), Olsson 2022 (induction heads),
  Sclar 2024 (FormatSpread methodology),
  Happe+Cito 2025 (cochise — comparator), Horizon3.ai
  2605.03034 (comparator).
- Federal-fit pitch updated with the 3-lab reproducible ablation
  table.
- Tag `v1.0-RC1` — first federally-deployable cut.

**Deliverable:** typed state schema, RFC 3161 anchoring, HSM key
integration, SBIR Phase I submitted, v1.0-RC1 tagged.

---

## Part VI — PR disposition

| PR | Current status | Disposition | Reasoning |
|---|---|---|---|
| #80 (anchor-stripped prompt + runtime gate) | open | KEEP, but rewrite runtime gate per Phase 2 inversion (whitelist-from-findings, not blacklist-from-anchors) | Architecturally directionally correct; needs invert |
| #81 (RAG substring filter) | open | ARCHIVE | Superseded by lab-tagged retrieval (PR #82); substring matching dropped procedural knowledge as false positives |
| #82 (lab-tagged corpus + engagement-scoped retrieval) | open | KEEP, MERGE | Architectural primitive that scales; foundation for Phase 1 multi-lab harness |
| #83 (planned: reproducibility harness) | none | NEW PR | Phase 0 deliverable; non-negotiable |
| #84 (planned: 3-lab eval harness) | none | NEW PR | Phase 1 deliverable |
| #85 (planned: substrate-aware LoRA + runtime gate inversion) | none | NEW PR | Phase 2 deliverable |
| #86 (planned: typed state schema + RFC 3161 + HSM) | none | NEW PR | Phase 3 deliverable |

**Action immediately:** close PR #81 with a comment explaining the
supersession. Re-target PR #80 for the gate inversion before merge.
Merge PR #82.

---

## Part VII — Risk register (with mitigations)

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| vLLM hot-swap state drift continues to confound reproducibility | HIGH | HIGH | Phase 0 Day 1 cold-restart diagnostic; if needed, move to one-vLLM-per-LoRA model |
| Substrate-aware LoRA v20 regresses local lab capability | MEDIUM | HIGH | A/B against v19 in Phase 2 Day 18-20; rollback if regression observed; treat v20 as side-by-side eval, not replacement |
| 3-lab eval harness consumes too much engagement time per code change | MEDIUM | MEDIUM | Optimize for parallel engagement runtime (Phase 5 in the original 90-day plan); accept slower iteration cadence as worth the rigor |
| NodeZero ships an open-source competitor in the 30-day window | LOW | HIGH | Their May-2026 paper explicitly disclaims plans to open-source the agent core (only `h3-cli` is public); we have a window |
| Cochise / D-CIPHER paper authors publish a follow-up that closes the substrate-anchoring gap | LOW | MEDIUM | Watch arXiv weekly; cite their work as prior, position auspex as the FEDERAL-FIT version (open weights + chain receipts) |
| DoW July 8 any-lawful-use go-live slips | LOW | LOW | Auspex's federal-fit pitch survives without the specific memo; the SBIR Phase I package is the immediate procurement vector |
| Cryptographic chain itself has an unidentified bug | LOW | CRITICAL | External security review of `internal/audit/*` before v1.0-RC1; consider engaging Trail of Bits or Galois for audit |
| The "regression" turns out to be a real architectural problem we haven't diagnosed | MEDIUM | HIGH | Phase 0 Day 3 is the gate. If we can't achieve reproducibility, we publicly disclose the limitation and pause federal pitch until we can. Honest is the moat. |

---

## Part VIII — Operator-touch decision gates

Auspex Praetor mode authorizes me to execute the technical plan
above autonomously, but the following gates require explicit operator
sign-off:

- **Phase 0 Day 3 gate**: if reproducibility is not achieved with
  cold vLLM restart, decision point: do we (a) pause and dig deeper,
  (b) accept variance bands and proceed with statistical N=5 per cell,
  or (c) pivot to a different model substrate?
- **Phase 1 Day 10**: publication decision. Do we make the
  reproducible ablation table public (auspex.thornveil.ai/bench,
  blog, arxiv preprint), or keep internal until SBIR Phase I lands?
- **Phase 2 Day 14**: corpus generation cost. ART + IATT ingestion +
  6-transform pipeline is ~12 hours of careful Python. Worth doing
  in-house or spawn an agent?
- **Phase 3 Day 21**: HSM vendor selection. Azure Key Vault is
  default; AWS CloudHSM or YubiHSM are alternatives. Federal
  customer preference may drive this.
- **Phase 3 Day 27**: SBIR Phase I submission timing. We send before
  DoW July 8 go-live but the exact week is operator-touch.

---

## Part IX — The one-paragraph play

We have an architecturally serious autonomous red team built on
open-weights Apache-2.0 reasoning, customer-controlled inference,
HMAC-anchored audit chains, and signed-scope wrapper gates. The
v37 capture established baseline capability. The GOAD ablation
series characterized cross-substrate failure mode with cryptographic
attribution — a disclosure no competing platform has published.
Today's environmental-drift discovery exposed a reproducibility
crisis we must fix in Phase 0; once fixed, Phase 1 establishes
multi-lab eval discipline; Phase 2 ships substrate-aware reasoning
via inverted runtime gate + variance-parameterized corpus + v20
LoRA; Phase 3 deepens the federal-fit moat via typed state passing,
RFC 3161 anchoring, HSM integration, and SBIR Phase I submission
before the DoW July 8 any-lawful-use go-live. 30 days. v1.0-RC1
tagged on Day 30. The publishable contribution is *"the only
autonomous offensive AI platform that can prove the limits of its
own capability with cryptographic receipts"* — and after Phase 0,
those limits are reproducible.

**Operator sign-off requested:** approve Phase 0 immediately (~3
days, zero-risk diagnostic), and pre-approve Phases 1-3 contingent
on Phase 0 success.
