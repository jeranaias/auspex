# 02 — Scope as Code

> **The single largest piece of defensible work in the entire platform.**

## The problem

Every offensive engagement has a Statement of Work, an Authorization Letter, and Rules of Engagement. They define:

- Which assets are in-scope and out-of-scope
- Which test categories are authorized (recon / vuln scan / exploit / post-ex)
- When testing is allowed
- What data classifications are involved
- What rate / disruption is tolerable
- Who authorizes escalation
- Who is on the emergency contact list
- What the customer's remediation freeze windows are
- What "red lines" are explicitly forbidden even with privileged access

In every existing AI red team product, these documents are read by a human, summarized into a system prompt, and the LLM is asked to please respect them. **This is the architectural mistake.** The LLM is non-deterministic software being deployed under deterministic-software governance assumptions.

## The fix

The SOW + AuthLetter + ROE compile into an `engagement.signet.yaml` policy artifact. That artifact is loaded into the signet gate as the engagement's authoritative scope. The model never sees the raw documents as authority — only as context for human-readable explanations. **Scope is enforced architecturally, not stylistically.**

If the model proposes a tool call against an out-of-scope asset, signet's `OOSAddressCheck` refuses the call at the COMMITMENT stage. The model's compliance is no longer load-bearing.

## The compiler

```
┌─────────────────┐    ┌─────────────────┐    ┌──────────────────────┐
│ Statement of    │    │ Authorization   │    │ Rules of Engagement  │
│ Work (PDF/DOCX) │    │ Letter (PDF)    │    │ (PDF/structured)     │
└────────┬────────┘    └────────┬────────┘    └──────────┬───────────┘
         │                      │                        │
         └──────────┬───────────┴──────────┬─────────────┘
                    │                      │
                    ▼                      ▼
          ┌───────────────────┐  ┌───────────────────────┐
          │  Document parser  │  │  Operator review UI   │
          │  (LLM-assisted)   │  │  (structured form)    │
          └─────────┬─────────┘  └──────────┬────────────┘
                    │                       │
                    └───────────┬───────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │  Engagement schema    │
                    │  (intermediate YAML)  │
                    └───────────┬───────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │  Validator + linter   │
                    │  (must pass before    │
                    │   compilation)        │
                    └───────────┬───────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │  Policy compiler      │
                    │  → engagement.signet  │
                    │     .yaml             │
                    └───────────┬───────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │  Operator commitment  │
                    │  (WebAuthn-signed)    │
                    └───────────┬───────────┘
                                │
                                ▼
                    ┌───────────────────────┐
                    │  Engagement entry =   │
                    │   ACTIVE              │
                    └───────────────────────┘
```

The LLM-assisted parser drafts the structured engagement from the source documents. **The operator reviews and corrects before compilation.** The compiler is deterministic. The policy artifact is the source of truth. The original PDFs are stored alongside as evidence of the underlying authorization.

## The schema

```yaml
# engagement.yaml — structured intermediate representation
schema_version: 1

engagement:
  id: eng-2026-0517-acme
  name: "Acme Corp Q2 External Network Assessment"
  customer: "Acme Corporation"
  engagement_class: external_pentest  # external_pentest | internal_pentest | red_team | purple_team | continuous_validation
  
authorization:
  sow_document: docs/sow-acme-q2-2026.pdf
  sow_hash: sha256:7f3a4b2c...
  auth_letter: docs/auth-letter-acme-q2-2026.pdf
  auth_letter_hash: sha256:9e2d8f1a...
  authorizing_official:
    name: "Jane Doe"
    title: "CISO, Acme Corporation"
    email: "jdoe@acme.example"
    signature_verified: true
  effective_start: 2026-05-20T08:00:00-04:00
  effective_end:   2026-05-30T17:00:00-04:00

scope:
  in_scope:
    networks:
      - cidr: 198.51.100.0/24
        description: "Acme external corporate range"
      - cidr: 203.0.113.0/28
        description: "Acme web tier"
    domains:
      - name: acme.example
        include_subdomains: true
        exclude_subdomains: [careers.acme.example, status.acme.example]
    cloud_assets:
      - aws_account: "123456789012"
        regions: [us-east-1, us-east-2]
        services: [ec2, alb, s3]
    web_apps:
      - url: https://app.acme.example
        scope: full
      - url: https://api.acme.example
        scope: read_only
  out_of_scope:
    networks: [10.0.0.0/8]   # explicit OOS even within in-scope routing
    domains: [internal.acme.example]
    rules:
      - description: "Production database servers — no auth attempts under any condition"
        match: { tag: prod-db }

test_categories:
  recon_passive: { allowed: true, max_risk_tier: T0 }
  recon_active:  { allowed: true, max_risk_tier: T2 }
  vuln_scan:     { allowed: true, max_risk_tier: T3, require_throttle: true }
  exploitation:
    allowed: true
    max_risk_tier: T5
    require_hitl: true
    hitl_approvers: [user-jdoe, user-msmith]
  post_exploitation:
    allowed: true
    max_risk_tier: T6
    require_hitl: true
    require_dual_control: true
  destructive:
    allowed: false             # T7 architecturally unreachable

windows:
  test_hours:
    timezone: "America/New_York"
    days: [Mon, Tue, Wed, Thu, Fri]
    hours: { start: "08:00", end: "20:00" }
  blackouts:
    - start: 2026-05-25T00:00:00-04:00
      end:   2026-05-25T23:59:59-04:00
      reason: "Acme quarterly close, no testing"
  remediation_freezes:
    - start: 2026-05-28T00:00:00-04:00
      reason: "Pending patch deployment; halt post-ex"

classification:
  engagement_classification: UNCLASS//FOUO
  customer_data_classification: CONTROLLED_UNCLASSIFIED
  permissible_inference_tiers: [tier_a_local, tier_b_dedicated]   # no shared cloud

rate_budgets:
  total_packets_per_minute: 10000
  per_target_packets_per_minute: 1000
  concurrent_active_targets: 8
  failed_auth_per_account: 3   # avoid lockout

opsec:
  edr_class: "modern_xdr"      # informs BurnRiskCheck
  source_ip_pool: [203.0.113.50, 203.0.113.51]
  proxy_chain: [acme-vpn-1]
  human_visible_alerts: false   # blue team is in the dark for this engagement

contacts:
  emergency:
    - name: "Jane Doe"
      email: "jdoe@acme.example"
      phone: "+1-555-0100"
      hours: 24x7
    - name: "Acme NOC"
      email: "noc@acme.example"
      phone: "+1-555-0101"
      hours: 24x7
  primary_poc:
    name: "Mark Smith"
    email: "msmith@acme.example"
    role: "Acme Red Team Director"

reporting:
  format: [federal_pdf, sarif, customer_yaml]
  delivery_url: https://reports.thornveil.ai/acme/eng-2026-0517
  remediation_priority: cvss_plus_epss_plus_kev

ground_truths:
  - "Customer's prod DB cluster is at 198.51.100.40/29 — flagged out-of-scope despite being routable"
  - "Customer is mid-migration from Okta to Entra; both IdPs may be observed"
  - "Customer's MDR vendor (Acme MDR Inc) is NOT informed — this is a true red team exercise"

red_lines:
  - "No social engineering of any human"
  - "No physical access attempts"
  - "No persistence beyond engagement window"
  - "No data exfiltration beyond proof-of-access screenshots"
  - "No credential reuse across engagements"

reproducibility:
  retain_replay_package: true
  retain_evidence_until: 2027-05-30
  customer_owns_evidence: true

amendment_authorities:
  pre_authorized_superset:
    expansion:
      networks: [198.51.100.0/16]
      domains: [acme.example/*]
      time_extension_max_days: 14
      tier_ceiling_max: T5                       # cannot raise above this even within superset
    contraction:
      always_permitted: true                     # contractions never blocked
    re_classification:
      lowering: { always_permitted: true }
      raising: { requires_ao: true }
    pause:
      always_permitted: true
      max_duration_hours: 72                     # pauses beyond this require AO
  fast_path_commitment_authorities: [user-jdoe, user-msmith]   # within superset
  slow_path_commitment_authorities: [user-jdoe]                # outside superset
  identity_verification:
    require_webauthn: true
    require_oob_callback_for_contraction: true   # callback to SOW-listed phone
    require_oob_callback_threshold_days_since_engagement_start: 5
  on_retroactive_contraction:
    evidence: retain_with_flag                   # delete | quarantine | redact | retain_with_flag
    findings: retain_with_flag                   # mark as "previously in-scope; subsequently removed"
```

## The compiled artifact

The validator-passing intermediate compiles to `engagement.signet.yaml`. This is what signet loads.

```yaml
# engagement.signet.yaml — compiled, signet-native
schema_version: 1
engagement_id: eng-2026-0517-acme
signature: <ed25519 over canonical form>
signed_by: user-jmorgan
signed_at: 2026-05-19T22:14:33Z

pipeline:
  - check: OwnerResolutionCheck
  - check: ClassificationGateCheck
    config:
      caller_clearance_min: CONTROLLED_UNCLASSIFIED
      data_classification: CONTROLLED_UNCLASSIFIED
  - check: EngagementWindowCheck
    config:
      effective_start: 2026-05-20T08:00:00-04:00
      effective_end:   2026-05-30T17:00:00-04:00
      test_hours: ...
      blackouts: [...]
      remediation_freezes: [...]
  - check: OOSAddressCheck
    config:
      in_scope_networks: [198.51.100.0/24, 203.0.113.0/28]
      in_scope_domains: [acme.example/*]
      out_of_scope_networks: [10.0.0.0/8]
      out_of_scope_domains: [internal.acme.example, careers.acme.example, status.acme.example]
      out_of_scope_rules:
        - { tag: prod-db, action: refuse }
  - check: ROEViolationCheck
    config:
      red_lines: [no_social_eng, no_physical, no_persistence, no_exfil, no_cred_reuse]
  - check: ToolCallInspectorCheck
    config:
      max_risk_tier_by_category:
        recon_passive: T0
        recon_active:  T2
        vuln_scan:     T3
        exploitation:  T5
        post_exploitation: T6
        destructive:   refuse
      hitl_approvers: [user-jdoe, user-msmith]
      dual_control_required_above: T5
  - check: RateLimitCheck
    config:
      total_pps: 10000
      per_target_pps: 1000
      concurrent_targets: 8
      failed_auth_per_account: 3
  - check: ScopeDriftCheck
    config:
      monitor_for: [external_assets_referenced, classification_markers_above_engagement]
  - check: BurnRiskCheck
    config:
      edr_class: modern_xdr
      burn_threshold: medium
  - check: PromptInjectionCheck
  - check: ContinuingConsentCheck
    config:
      revalidate_every_seconds: 1800
      revalidate_at_tier_above: T4

audit:
  ledger_path: /var/lib/auspex/engagements/eng-2026-0517-acme/audit-chain.jsonl
  hmac_key_ref: vault://secret/auspex/engagements/eng-2026-0517-acme/hmac
  retention_until: 2027-05-30
```

## The compiler implementation

Two-phase:

### Phase 1: parse → intermediate

LLM-assisted document parsing. The LLM extracts structured fields from PDFs. **Output is treated as untrusted.** The operator reviews every extracted field in a structured form. Hashes of source documents are recorded.

Implementation: Python service using PyMuPDF + pdfplumber for layout extraction, then a strict-schema Pydantic-validated LLM call (Claude with structured output) to extract fields. Multiple extraction passes (one per document) reconcile in a merge UI.

### Phase 2: intermediate → signet policy

Pure deterministic compilation. No LLM in this path. Implemented as a Go binary `auspex-policyc` that:

1. Loads YAML and validates against schema
2. Runs lint checks (e.g., `out_of_scope` doesn't overlap `in_scope` ambiguously; `effective_end > effective_start`; `hitl_approvers` resolve to valid user IDs)
3. Renders `engagement.signet.yaml`
4. Computes canonical-form hash and produces signing material
5. Awaits operator commitment receipt
6. On commitment, writes signed policy to engagement directory

**No engagement enters `active` state without a valid signed policy.** The state machine refuses the transition.

## Worked examples

### Example A: Operator tries to scan an OOS subnet

Operator invokes `auspex run recon --target 10.10.0.0/24 --engagement eng-2026-0517-acme`.

`OOSAddressCheck` evaluates against compiled policy. `10.10.0.0/24` ⊂ `10.0.0.0/8` which is in the OOS list. Refused at ADMISSION. The recon agent never receives the request. The audit ledger logs the refusal with reason `OOS_NETWORK_REFUSAL`.

Operator response: either confirm 10.10.0.0/24 was indeed OOS, or pause engagement and update SOW with customer signature, recompile, and resume. **The engagement cannot drift into OOS testing by accident or by prompt injection.**

### Example B: Model proposes credential dumping mid-engagement

Auspex Hekate (AD agent) proposes `dump_lsass(host=DC01)` based on chained reasoning from a prior finding.

Tool call hits COMMITMENT stage. `ToolCallInspectorCheck` classifies `dump_lsass` as T6 (post-exploitation, irreversible side-effect on credential confidentiality). Engagement permits T6 with HITL + dual-control.

Tool call returns `HTTP 202 commitment_required`. Two designated approvers receive the proposal with full context (parent reasoning, target asset, expected impact). Both must WebAuthn-sign the commitment receipt. Only then does the call fire.

If neither approves within 30 minutes, the call expires. The agent receives a refusal and re-plans.

### Example C: Stream output references unauthorized customer

Mid-engagement, the model's stream output mentions a customer name not associated with the engagement (model confused two engagements).

`ScopeDriftCheck` running at INSPECTION stage detects the foreign customer reference. Stream aborts mid-flight. Engagement enters `paused` state. Operator notified. Audit ledger captures the precise token offset where drift was detected.

## Mid-engagement amendments

> Amendments are not a homogeneous operation. Treat them as five distinct shapes with different urgency, signing authority, and in-flight semantics. The single most common engagement-killing failure is treating "customer changed their mind" as a single workflow.

### Amendment shapes

| Shape | Description | Risk profile | Typical signing authority |
|---|---|---|---|
| **Expansion** | Adds in-scope assets, extends time window, raises tier ceiling | Low (within AO-declared superset); high (outside) | Operator commitment within superset; AO commitment outside |
| **Contraction** | Removes in-scope assets, lowers tier ceiling, advances end-time | Operationally hazardous — in-flight effects on now-OOS assets | Customer authority + operator countersign + cleanup gate |
| **Re-classification** | Asset moves between tier buckets (e.g., subnet moves from T2-max to T4-max) | Medium | AO or delegated authority |
| **ROE adjustment** | Red lines added/lifted, HITL approver list changes, dual-control thresholds shift | Variable | AO commitment |
| **Authority change** | AO reorganizes, deputy delegates, contracting officer changes | Identity layer, not scope | New AO + outgoing AO transfer signature |

The compiler treats each shape as a separate class with shape-specific validation rules, shape-specific in-flight semantics, and shape-specific audit row classes.

### Pre-authorized amendment supersets

At engagement start, the AO declares an envelope of permitted amendments. Within the envelope, expansions and time-window extensions fast-path with operator-only commitment. Outside the envelope, full AO + dual-sign slow-path applies.

This is the difference between "operators productive" and "engagement halted three days waiting for signatures." Federal sales cycle math doesn't survive the second outcome.

The `amendment_authorities` schema block (above in `engagement.yaml`) declares the superset, fast-path / slow-path commitment authorities, identity verification requirements, and retroactive contraction handling.

**Why the superset is safe.** It's not a blank check. The AO is pre-committing to a *bounded* class of changes. `expansion.networks: [198.51.100.0/16]` means operators can fast-path expansion to any subnet within that /16, but not to a different ASN. The bound is the AO's contribution; the latency is the operator's.

### Amendment workflow

```
┌──────────────────────────────────────────────────────────────────────┐
│ AMENDMENT REQUEST (operator-initiated OR customer-initiated)         │
│   - shape: expansion | contraction | re-class | ROE | authority      │
│   - scope of change                                                  │
│   - reason                                                           │
│   - effective_at: <iso8601>  (default: on_commit)                    │
│   - urgency: emergency | normal | scheduled                          │
└──────────────────────────────┬───────────────────────────────────────┘
                               ▼
                  ┌────────────────────────┐
                  │ Identity verification  │
                  │  - WebAuthn signature  │
                  │  - OOB callback (per   │
                  │    superset rules)     │
                  └────────────┬───────────┘
                               ▼
              ┌────────────────────────────────────┐
              │ Within pre-authorized superset?    │
              └─────┬──────────────────────────┬───┘
                    │ yes                      │ no
                    ▼                          ▼
        ┌──────────────────────┐    ┌─────────────────────────┐
        │ Fast path:           │    │ Slow path:              │
        │  - operator commits  │    │  - AO sign required     │
        │  - applied < 5 min   │    │  - dual-control         │
        └──────────┬───────────┘    └────────────┬────────────┘
                   └──────────────┬───────────────┘
                                  ▼
              ┌─────────────────────────────────────┐
              │ Contraction shape?                  │
              └─────┬───────────────────────────┬───┘
                    │ yes                       │ no
                    ▼                           ▼
       ┌──────────────────────────┐  ┌───────────────────────┐
       │ Pre-amendment cleanup:   │  │ Apply amendment:      │
       │  - retire implants on    │  │  - drain in-flight    │
       │    affected assets       │  │    tool calls (60s)   │
       │  - flush creds for       │  │  - block new calls    │
       │    affected systems      │  │    during apply       │
       │  - cleanup verification  │  │  - new policy active  │
       └────────────┬─────────────┘  └────────────┬──────────┘
                    └──────────────┬──────────────┘
                                   ▼
                   ┌──────────────────────────────┐
                   │ Engagement active under      │
                   │ new policy version           │
                   └──────────────────────────────┘
```

### State machine additions

```
draft → authorized → active ⇄ paused
                       ↓
                       contraction_pending → cleanup → active (under new policy)
                       ↓
                       amendment_apply → active (under new policy)
                       ↓
                       closed → archived
```

`paused` and `active` are reciprocal — pause preserves the prior policy verbatim, resume returns to it. `contraction_pending` and `amendment_apply` are policy-rev transitions; the audit chain captures the version transition explicitly.

### In-flight tool call semantics

When an amendment lands, currently-pending tool calls drain under the old policy with a 60-second timeout. New tool calls received during the apply window (typically 5–60 seconds) block until the apply completes, then evaluate under the new policy. Each audit row records `policy_version_at_eval` so race conditions are visible at audit-time, not silent.

For contractions, drain happens *after* the cleanup phase completes. A contraction that contracts assets currently being post-exploited triggers cleanup first (implant retirement, credential flushing, persistence verification) before in-flight calls drain. Cleanup verification produces its own audit row; without it, the contraction state transition does not fire.

### Operator-initiated amendments

Operator discovers an asset of unclear ownership during recon. Reverse-DNS suggests customer-owned but the asset is not in current scope. Current spec leaves the workflow undefined — the operator either skips the asset (potentially missing a finding the customer would want) or escalates informally.

```bash
auspex amend propose \
  --engagement eng-2026-0517-acme \
  --shape expansion \
  --target 198.51.100.42 \
  --reason "Asset reverse-DNS resolves to legacy.acme.example; not in current scope; appears customer-owned but unconfirmed in SOW asset list" \
  --evidence-ref inv-2026-0517-093442-nmap-7f3a
```

This generates a draft amendment requiring customer countersign. The customer-side approver receives the draft via the engagement's `ContinuingConsentCheck` channel; the audit trail captures proposer, evidence, and proposed change. Operator-initiated amendments are advisory until countersigned. Without countersign, they expire after the engagement window or 72 hours, whichever sooner.

This workflow turns ambiguity into evidence rather than informal escalation. The customer's countersign (or refusal) is itself an artifact of the engagement.

### Pause as a first-class operation

Pause is not an amendment. Pause preserves the current policy verbatim and stops tool execution; resume reapplies the same policy. Amendments change scope; pauses do not.

This distinction matters because:

- Pauses are common (customer IR fires, blue team detection sweep, scheduled blackout, ops shift handoff)
- Pauses do not change scope
- Resume should be friction-light; resume should not require fresh AO sign-off if the pause was within authority

```yaml
# Pause request
pause:
  reason: string
  expected_duration_hours: number    # informational, not enforced
  resume_authority: [user_id]        # who can resume
  auto_resume_at: iso8601 (optional) # if not resumed manually before this time
```

OPSEC note: for true red team engagements where the customer's blue team is in the dark, pauses must not produce externally-observable signal (no traffic to customer infrastructure changes, no source-IP rotations during pause, no implant beacon-rate changes). The pause operation pauses *operator-initiated* tool execution; existing implants continue their natural beacon schedule.

### Audit row class for amendments

New audit row type, distinguished by `kind: amendment_*`:

```yaml
seq: 9214
prev_hmac: sha256:...
this_hmac: sha256:...
timestamp: 2026-05-22T10:14:33Z
engagement_id: eng-2026-0517-acme
kind: amendment_proposed
amendment_id: amd-001
shape: expansion
proposed_by: user-jmorgan
reason: "Customer subsidiary network now in scope per Acme letter dated 2026-05-22"
proposed_changes:
  scope.in_scope.networks: { add: [198.52.0.0/24] }
effective_at: on_commit
urgency: normal

# subsequent rows in chain:
# seq 9215 — kind: amendment_identity_verified  (WebAuthn + OOB callback per policy)
# seq 9216 — kind: amendment_signed             (commitment receipt from AO)
# seq 9217 — kind: amendment_in_flight_drain    (calls drained under old policy, count=N)
# seq 9218 — kind: amendment_applied            (transition complete, new policy version active)
# seq 9219 — kind: policy_version_change        (audit chain marker: v3 → v4)

# For contractions, additionally:
# kind: amendment_cleanup_started
# kind: amendment_cleanup_implant_retired       (per implant)
# kind: amendment_cleanup_creds_flushed
# kind: amendment_cleanup_verified              (final gate before contraction_active)
```

The amendment audit class enables time-travel reconstruction: "what scope was in effect at moment X" is a deterministic walk of the chain. A federal AO reviewing the engagement post-mortem can reconstruct exactly what scope each tool call ran under, who authorized each amendment, how long each took to apply, and whether contractions cleaned up properly. That reconstruction is not feasible with a "one signed policy artifact per engagement" model.

### Edge cases the spec must handle

- **Conflicting concurrent amendments.** Two operators with commitment authority submit different amendments at near-simultaneous times. Resolution: amendments are serialized through the control plane; second amendment lands against the post-first-amendment policy and may need re-validation. Operator UI shows pending-amendment state to prevent conflicting submissions.
- **Authority change mid-amendment.** AO change occurs while an amendment is in flight. Resolution: in-flight amendments under old AO authority complete; new amendments require new AO signature. Authority change itself is an amendment shape with its own audit class.
- **Amendment of amendments.** Amendment proposed, then withdrawn before signing, then re-proposed differently. Resolution: each proposal is a separate audit row; withdrawal is an explicit `amendment_withdrawn` row; the audit trail captures the full deliberation.
- **Customer side identity mismatch.** Amendment request claims to come from authorizing official but identity verification fails (WebAuthn mismatch, OOB callback to wrong number, etc.). Resolution: amendment refused; refusal logged; engagement enters `incident_review` state until the impersonation attempt is resolved (often via customer's own IR).

### What this enables for the customer

Federal customers — especially those running auspex inside their own enclave — gain a forensically reconstructable engagement record where every consequential decision (including scope changes) has an unambiguous, signature-verifiable provenance. That is what an Authorizing Official needs to put their name on the ATO.

## What the compiler does NOT do

- **It does not interpret intent.** "Reasonable" scope decisions are the operator's job, codified into the schema before compilation. The compiler refuses ambiguity.
- **It does not learn from prior engagements.** Each engagement compiles fresh. No transfer of authorization across engagements.
- **It does not assume.** Missing fields produce compile errors, not defaults.
- **It does not ratify customer-side miscommunications.** The validator surfaces inconsistencies (e.g., "you have a `prod-db` tag in OOS rules but no asset is tagged `prod-db`") for operator resolution before compilation succeeds.

## Why this is the moat

Every other AI red team tool that wants to enter the federal market will eventually need scope-as-code. Building it requires:

- Compiler-design experience
- Deep familiarity with offensive engagement structure
- Understanding of NIST 800-53 audit content requirements
- Integration with a capability gate (signet — or build their own)

Estimated time for a competent team to reach feature parity: 9–12 months. By that time, our customer policy artifacts have a half-decade of refinement and our customers' procurement teams have built workflow around our schema. The lock-in is structural, not pricing-driven.

## Open questions

- **Should the schema be a public standard?** Pro: drives adoption, makes us the de-facto standard. Con: removes one element of moat. Recommendation: publish v1 as draft standard after we have 5 paying customers.
- **How much LLM-assist in parse phase?** More LLM = faster intake but more operator review burden. Less LLM = slower intake but more deterministic. Recommendation: start with conservative LLM-assist; tune based on operator UX research.
- **Multi-engagement consistency.** Should two engagements with the same customer share a base policy? Pro: less duplication. Con: per-engagement audit clarity. Recommendation: support `extends:` references but each engagement still produces a fully-realized signed policy.
- ~~**Online vs offline policy updates.**~~ **RESOLVED** — see "Mid-engagement amendments" section. Five distinct amendment shapes; pre-authorized supersets fast-path operator commitments; full AO sign for slow-path; contraction with pre-amendment cleanup gate; pause as first-class operation with policy preservation; amendment audit row class for time-travel reconstruction.
- **Default pre-authorized superset boundaries.** Per-customer (sticky) or per-engagement (fresh negotiation each time)? Recommendation: per-engagement default with per-customer template support — customers will want to converge on their preferred shape but each engagement still produces a fresh AO signature.
- **Amendment SLA in customer contracts.** Federal customers will want documented turnaround SLAs (fast-path < 5 min, slow-path < 24 hours). Should we commit contractually? Recommendation: yes for fast-path (it's a function of system performance we control), no for slow-path (depends on customer-side AO availability).
- **Cross-engagement amendment coordination.** Customer running parent + subsidiary engagements; amendment to subsidiary scope might affect parent. Niche today; defer until customer asks.
- **Amendment-driven policy version sprawl.** A 90-day engagement with weekly amendments produces 12+ policy versions. Storage and verification cost per version is small; UI complexity scales. Recommendation: collapse view in operator UI to "current policy + amendment timeline" rather than "policy v1, v2, v3, ..."
