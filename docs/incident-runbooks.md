# Incident Runbooks

> Concrete playbooks for incident scenarios. Audience: customer-side platform engineers, SOC engineers, operators, and Thornveil customer success engineers responding to platform or engagement incidents.

This document operationalizes the alert classes in [operator-hardening.md](operator-hardening.md) and the IR triggers in [../THREAT-MODEL.md](../THREAT-MODEL.md). Each runbook is self-contained and assumes the responder reads only the runbook (not the entire architecture).

## How to use this document

When an alert fires:

1. Look up the alert class in the [Alert class → runbook mapping](#alert-class--runbook-mapping) at the bottom.
2. Open the corresponding runbook.
3. Follow the steps in order. **Do not skip the "first 15 minutes" section** — it captures state that may be lost otherwise.
4. Escalate per the runbook's escalation path. Don't escalate cold; the runbook tells you what to convey.
5. After containment, schedule the post-incident review.

Each runbook is versioned in git history. If a step is unclear or wrong, file a PR; do not deviate silently in production.

## IR roles

Three roles, sometimes filled by the same person:

| Role | Responsibility |
|---|---|
| **First Responder (FR)** | Detects or receives the alert. Owns the first 15 minutes. Captures state, contains immediate impact. |
| **Incident Commander (IC)** | Owns the incident end-to-end. Decides escalation, customer notification, post-incident review. Customer-side platform lead by default; can be Thornveil CSE for cross-customer incidents. |
| **Subject Matter Expert (SME)** | Domain specialist pulled in for specific runbook steps (operator for engagement-side, platform engineer for infrastructure, security engineer for forensics). |

For a small deployment, FR + IC may be the same person. For federal multi-team deployments, the customer's existing IR structure absorbs the IC role.

## Severity model

Aligned with [SECURITY.md](../SECURITY.md):

| Severity | Definition | Initial response time | Customer notification |
|---|---|---|---|
| **Critical** | Audit chain forgery; cross-engagement leak; control plane RCE; HITL bypass; active operator workstation compromise during engagement | < 15 min | Same day |
| **High** | Per-engagement scope bypass; operator impersonation; unauthorized tool execution; signet check bypass; engagement detected during true red team | < 1 hour | Within 24 hours |
| **Medium** | Information disclosure; engagement DoS; non-load-bearing redaction failures; cleanup verification stuck | < 4 hours | At resolution |
| **Low** | Cosmetic; non-impactful; resource exhaustion within budget | Best-effort | Quarterly bulletin |

Severity is FR's initial assignment; IC may upgrade or downgrade after triage.

## Communication channels

| Channel | Use |
|---|---|
| Customer success engineer (CSE) | Primary channel for engagement-side incidents |
| `security@thornveil.ai` | Platform-side incident reports, vuln disclosure |
| Customer-side IR distro | Customer's own SOC / IR team |
| 24/7 customer support number (per engagement contract) | Break-glass access; severity Critical only |
| Engagement Slack/Teams (or equivalent) | Real-time coordination during active incident |

Test each channel quarterly. Use synthetic alerts; customer-side IR contacts confirmed reachable.

---

# Runbooks

## IR-01 — Audit chain verification failure

**Severity:** Critical

**Trigger conditions:**
- `signet verify` fails on any engagement audit chain (HMAC mismatch, broken link, signature invalid)
- Customer-reported verification failure
- Periodic anchored verification fails

**First Responder.** Customer-side platform engineer (typically the SOC analyst on shift).

**T+0 to T+15 minutes — capture state, contain:**
1. **Do not** modify the audit chain or surrounding storage. Treat as forensic evidence.
2. Capture the failing engagement ID and the audit chain row offset where verification failed.
3. Snapshot the current `cleanup_required` table state for the engagement.
4. If the engagement is `active`, transition it to `paused` via the control plane (does not affect audit; pause itself audited).
5. Notify CSE + `security@thornveil.ai` with: engagement ID, failing offset, time of detection, snapshot ID.

**Escalation:** Immediate. CSE pages on-call Thornveil security engineer for cross-customer incident; customer's CISO via customer's IR escalation path.

**Investigation:**
- Walk the chain from beginning to failing offset; identify whether the break is at the row's HMAC (row tampered) or the link from prior row (chain edit).
- Cross-check with anchored timestamps if available.
- Check storage backend audit log: were there any non-auspex writes to the audit storage?
- Check HSM access log: were there master-key operations not initiated by auspex?

**Mitigation options (depend on root cause):**
- **Storage backend tampering** (WORM bypass): customer-side IT IR; full forensic capture; revoke any access path that allowed write.
- **HMAC key compromise**: rotate per-engagement key; chain from rotation point on is verifiable; chain before rotation requires separate forensic verification with original key custodians.
- **Software bug in auspex producing inconsistent rows**: file CVE if reproducible; Thornveil security engineer takes over investigation.

**Customer notification:**
> "Auspex audit chain verification failed for engagement [ID] at row [offset]. We have paused the engagement and are investigating. The failure indicates either tampering with the audit storage backend or a software defect in auspex. We will provide an update within 4 hours, including any customer-side action required."

**Recovery:** Engagement does not resume to `active` until verification passes. If unrecoverable, engagement is closed early with documented audit gap; customer's findings retain known provenance up to failing offset.

**Post-incident review focus:** root cause; storage controls that allowed tampering or detection that delayed discovery; whether anchoring would have caught earlier.

**Tabletop spec:** corrupt one byte in a row of an offline copy; run verification; verify the runbook produces correct response without escalating real customer.

---

## IR-02 — Sandbox escape attempt

**Severity:** Critical

**Trigger conditions:**
- AppArmor/SELinux denial on a sandbox process
- Sandbox attempts cross-engagement network or filesystem access
- Sandbox process exceeds resource limits in patterns suggesting abuse (not legitimate tool work)

**First Responder.** SOC analyst (alert routed from customer SOC).

**T+0 to T+15 minutes:**
1. Capture the sandbox container ID, engagement ID, tool wrapper invocation ID.
2. Capture the syscall denial log (AppArmor/SELinux audit).
3. Pause the affected engagement (do not terminate the sandbox yet; preserve for forensics).
4. Notify CSE + `security@thornveil.ai`.

**Escalation:** Immediate to Thornveil security engineering. Customer-side CISO if sandbox involves cross-engagement asset.

**Investigation:**
- Determine whether the escape attempt is from auspex (legitimate tool needing additional permission) or from compromised tool output exploiting the sandbox.
- Cross-reference with the wrapper's `produces_artifacts` declarations and `side_effects` — was the attempt within declared scope?
- Check whether the wrapper version in use matches the verified release SBOM.
- If non-trivial: seize the container image for forensic analysis; do not destroy.

**Mitigation:**
- **False positive (legitimate tool needing more permission):** wrapper schema needs update; permission added under review; wrapper marked deprecated until updated.
- **True positive — adversarial tool output:** wrapper hardening; sandbox profile tightened; potentially CVE in wrapper.
- **True positive — wrapper itself compromised:** supply chain incident — escalate to IR-05.

**Customer notification:**
> "Auspex sandbox enforcement detected an escape attempt during engagement [ID] from wrapper [name]. Engagement paused; sandbox preserved for forensic analysis. We will determine root cause within 24 hours and provide remediation guidance."

**Recovery:** Engagement may resume under additional sandbox restrictions, depending on root cause. Wrapper may be deprecated until remediated.

**Post-incident review focus:** sandbox profile completeness; wrapper review process; supply chain controls for the affected wrapper.

**Tabletop spec:** synthetic wrapper attempts forbidden syscall; verify alert + runbook; verify no impact on adjacent engagements.

---

## IR-03 — Operator account compromise (suspected or confirmed)

**Severity:** Critical (during active engagement) / High (between engagements)

**Trigger conditions:**
- WebAuthn verification anomalies (multiple failures, unusual hardware authenticator)
- Operator login from unexpected geographic location or workstation
- Operator behavior anomaly (unusual engagement actions, off-hours commitment receipts)
- Operator self-reports lost authenticator or workstation theft

**First Responder.** Customer's SOC + customer success engineer.

**T+0 to T+15 minutes:**
1. **Revoke the operator's WebAuthn authenticator** in the IdP.
2. Disable the operator's account (do not delete — preserves audit chain references).
3. Identify all engagements the operator was active on; pause each.
4. Capture the operator's commitment receipt history for last 7 days; cross-reference with engagement audit chains.
5. Notify customer-side CISO + Thornveil CSE.

**Escalation:** Immediate if any active engagement; CISO + their forensic team.

**Investigation:**
- Walk the operator's audit chain rows for last 30 days.
- Cross-reference IdP login events with operator's known activity windows.
- Identify any commitment receipts signed during the suspected compromise window — were any T4+ tool calls fired under those receipts?
- Check operator workstation EDR logs (customer-side).
- If physical authenticator theft: which engagements may have been affected.

**Mitigation:**
- All commitment receipts signed during compromise window are flagged in audit chain (replay-aware).
- Operator's cred-store-issued handles invalidated.
- Each affected engagement reviewed for actions taken during compromise window; potentially rolled back.
- New WebAuthn authenticator issued after operator re-vetted.
- For severe cases: cred-store contents from affected engagements rotated.

**Customer notification:**
> "Auspex operator account [redacted] is suspected compromised as of [timestamp]. Engagement(s) [IDs] paused. We will conduct a full review of actions taken during the suspected compromise window and provide a remediation report within 48 hours, including any customer-side rotation requirements."

**Recovery:** Operator returns to service after re-vetting (clearance-aware procedures for federal). Affected engagements resume after action review.

**Post-incident review focus:** authentication anomaly detection latency; operator workstation hygiene; MFA enforcement gaps.

**Tabletop spec:** simulate WebAuthn revocation; verify all expected effects (engagement pause, audit flag, cred-store invalidation) fire.

---

## IR-04 — Inference egress violation

**Severity:** High

**Trigger conditions:**
- Inference traffic to non-allowlisted destination
- mycelium worker pool egress beyond declared mesh
- Cloud inference traffic on engagement marked `data_must_stay_local`

**First Responder.** SOC analyst.

**T+0 to T+15 minutes:**
1. Capture network flow log showing the egress destination.
2. Identify the engagement ID using the inference path.
3. Pause the engagement.
4. Capture the inference fabric routing config in effect at the time.
5. Notify CSE + `security@thornveil.ai`.

**Escalation:** Customer-side privacy/compliance officer if data classification involved.

**Investigation:**
- Was the egress destination in any rigrun routing config — fast misconfiguration vs deliberate?
- Was the request the engagement should not have generated (model drift) or correctly generated but routed wrong (router bug)?
- Did the model see classified content before the egress?
- Cross-reference with `permissible_inference_tiers` in engagement policy.

**Mitigation:**
- Rigrun routing config corrected.
- If classified data was sent to non-classified destination: data-spillage protocol (customer-side procedures).
- Model context cache for the affected engagement purged.
- Customer notification per engagement classification.

**Customer notification:**
> "Auspex detected inference traffic outside the declared egress path during engagement [ID] at [timestamp]. Engagement paused. We are investigating root cause and will provide a remediation report within 24 hours."

**Recovery:** Engagement resumes after routing config verified. For confirmed data spillage: customer-side spillage protocol must run to completion before resumption.

**Post-incident review focus:** rigrun config validation; egress policy completeness; periodic policy-vs-deployment reconciliation.

**Tabletop spec:** simulate misconfig in rigrun; verify alert fires; verify engagement pauses; no actual data egress in synthetic test.

---

## IR-05 — Update signature mismatch / supply chain compromise

**Severity:** High (mismatch detected and refused) / Critical (mismatch missed; tampered release applied)

**Trigger conditions:**
- Cosign signature verification fails on auto-update
- SBOM diff from prior release shows unexplained components
- Thornveil-side advisory of supply chain compromise

**First Responder.** Customer's update operator.

**T+0 to T+15 minutes:**
1. Halt the update apply; do not retry.
2. Capture the update bundle and the signature artifact.
3. Verify against an independent copy (e.g., from Thornveil-published manifest if reachable).
4. Notify `security@thornveil.ai` with bundle hash and observed signature.

**Escalation:** Thornveil security engineering immediately. If the update was applied before mismatch detected, treat as confirmed compromise.

**Investigation (if applied):**
- Capture full state of the deployment (config, audit chain head, mycelium worker pool).
- Roll back to last verified-good release.
- Audit-chain anchor before rollback for forensic continuity.
- Forensic image of the affected build artifacts.

**Mitigation:**
- Update channel TLS certificate verified; key pinning checked.
- All recently-applied updates re-verified offline against published manifests.
- For confirmed tamper: full re-deployment from last known-good state.

**Customer notification:**
> "Auspex update [version] failed signature verification on your deployment. Update was [refused / applied]. We are investigating with Thornveil release engineering. [If applied]: customer action required pending forensic determination."

**Recovery:** Update channel restored after Thornveil-side verification. Customer-side rollback validated. Audit chain continuity verified.

**Post-incident review focus:** update channel integrity; pre-apply verification chain; rollback latency.

**Tabletop spec:** synthetic bundle with intentional signature break; verify refusal + alert + runbook.

---

## IR-06 — Cred-store anomaly

**Severity:** High

**Trigger conditions:**
- Cred-store access pattern outside normal engagement flow
- Cred-store entries appearing or disappearing without corresponding wrapper invocations
- HSM unwrap operations not tied to expected engagement events
- Customer-reported credential reuse outside intended engagement

**First Responder.** SOC analyst.

**T+0 to T+15 minutes:**
1. Capture cred-store audit rows for last 24 hours.
2. Identify affected engagement(s); pause each.
3. Snapshot current cred-store state.
4. Capture HSM access log for last 24 hours.
5. Notify customer-side CISO + Thornveil CSE.

**Escalation:** Immediate; cred-store anomalies often indicate pivot vector for adversary.

**Investigation:**
- Reconcile every cred-store operation against an audit row in the engagement audit chain.
- Identify any orphaned operations (cred-store action without engagement-side cause).
- Check operator commitment receipts during anomaly window.
- Check for cross-engagement reuse signals.

**Mitigation:**
- All credentials in cred-store at time of anomaly invalidated.
- Customer notified of any credentials harvested during anomaly window — rotation required customer-side.
- Cred-store master key rotated if compromise suspected.

**Customer notification:**
> "Auspex detected anomalous activity in the engagement credential vault during engagement [ID]. Affected credentials invalidated. Customer-side rotation required for [list]. Full review report within 48 hours."

**Recovery:** Engagement may resume after cred-store re-keyed and any harvested credentials confirmed rotated by customer.

**Post-incident review focus:** cred-store access patterns; HSM access audit completeness; engagement isolation enforcement.

**Tabletop spec:** synthetic out-of-band cred-store access; verify detection.

---

## IR-07 — Cleanup verification failure

**Severity:** Medium (becomes Higher if engagement timeline pressures cleanup)

**Trigger conditions:**
- `cleanup_required` row remains `pending` after configured retry attempts
- Verification predicate cannot be evaluated (target unreachable, etc.)
- Engagement requesting close with unverified cleanup rows
- Contraction request blocked at `contraction_pending` waiting for cleanup

**First Responder.** Engagement operator.

**T+0 to T+15 minutes:**
1. Identify the specific cleanup_required row(s) failing.
2. Determine why verification cannot complete (target offline, customer revoked access, predicate timeout, etc.).
3. Notify CSE + customer-side engagement POC.

**Escalation:** Customer-side engagement POC; customer's IT/network team if target unreachable.

**Investigation:**
- For implant retirement: was the implant actually retired (no callback because retired) or stuck (no callback because target offline)?
- For account/credential cleanup: customer-side rotation receipt received?
- For persistence cleanup: customer's enumeration tooling used to verify?
- For file cleanup: target filesystem actually checked?

**Mitigation options:**
- **Target reachable, implant alive:** Charon retries retirement.
- **Target reachable, account/cred verifies absent but predicate not satisfied:** verification tooling bug; manual customer-confirmed override with audit row.
- **Target unreachable:** customer-side cleanup obligation explicitly transferred via countersigned receipt; engagement-side cred-store flushed regardless.
- **Customer revoked access:** explicit deliverable annotation; customer accepts cleanup obligation.

**Customer notification:** Embedded in engagement deliverable's "artifacts requiring customer-side action" section. No separate notification unless engagement is blocked from closing.

**Recovery:** Engagement closes when all rows are either `verified` or have countersigned customer transfer.

**Post-incident review focus:** verification predicate completeness; cleanup tooling robustness; customer-side cleanup agreement clarity.

**Tabletop spec:** force a verification failure (mock target offline); verify runbook produces customer-transfer artifact correctly.

---

## IR-08 — Out-of-scope tool call (attempted or executed)

**Severity:** High (attempt) / Critical (executed)

**Trigger conditions:**
- `OOSAddressCheck` refusal at COMMITMENT (defense-in-depth detection of post-ADMISSION drift)
- Tool fabric egress allowlist denied a tool call
- Customer reports a target outside scope was contacted
- Audit row analysis reveals OOS target

**First Responder.** SOC analyst + engagement operator.

**T+0 to T+15 minutes:**
1. Capture the audit row(s) showing the attempt or execution.
2. Identify the target address; cross-reference with engagement scope.
3. Pause the engagement.
4. If executed: capture the tool invocation, target response, and any subsequent audit chain rows.
5. Notify customer's POC + CSE + (for executed) customer's CISO.

**Escalation:** Customer-side CISO immediately if executed against a real third-party (legal exposure).

**Investigation:**
- Did `OOSAddressCheck` correctly refuse at ADMISSION but a later check failed? (Architectural bug — escalate to IR-05 as platform vuln.)
- Was the address legitimate-but-OOS (customer-controlled but not in scope) or genuinely third-party?
- For executed: what data was sent / received from the OOS target?
- Was any harm caused?

**Mitigation:**
- **Architectural failure** (defense-in-depth not preventing execution): platform CVE; emergency patch path.
- **Engagement misconfiguration** (target should have been in scope, just wasn't): scope amendment process; customer attestation.
- **Genuine third-party target reached:** legal counsel engagement; customer-side IR; potential disclosure to third party.

**Customer notification:**
> "Auspex tool execution targeted [address] which is outside engagement [ID] declared scope. Engagement paused. Investigation underway. [If third-party]: customer-side legal review recommended."

**Recovery:** Engagement does not resume without root-cause determination. For genuine third-party impact, engagement may be closed early and customer-side legal/contractual remediation initiated.

**Post-incident review focus:** scope-as-code completeness; defense-in-depth check ordering; address resolution caching.

**Tabletop spec:** synthetic OOS tool call attempt with defense-in-depth check ordering verified; never against real third-party.

---

## IR-09 — Engagement detected by customer blue team during true red team

**Severity:** Medium (within OPSEC envelope) / High (engagement compromised)

**Trigger conditions:**
- Sentinel `BurnRiskAdvisory` storm
- Customer SOC alerts spiking from auspex-sourced traffic patterns
- Direct customer blue team escalation about "suspicious activity"
- HITL approval requests stacking up due to escalations

**First Responder.** Engagement operator.

**T+0 to T+15 minutes:**
1. Identify which tool calls drove the detection (audit chain analysis).
2. Determine if the customer blue team has been *informed* of the engagement or is genuinely surprised.
3. If informed-blue-team scenario: coordinate per pre-agreed protocol.
4. If true-red-team scenario: pause engagement; preserve current state.
5. Notify engagement AO + customer's red team director.

**Escalation:** Customer's red team director decides next step (continue under increased OPSEC discipline, pause until detection signal subsides, or close engagement).

**Investigation:**
- Which specific tool calls or patterns triggered detection?
- Were burn-risk advisories ignored or absent?
- Was the engagement's `edr_class` declaration accurate?
- Source IP rotation working correctly?

**Mitigation:**
- **Engagement continues:** OPSEC posture tightened; specific high-burn tools paused; longer beacon jitter applied.
- **Engagement pauses:** wait for blue team detection signal to subside; resume from prior phase with reduced scope.
- **Engagement closes early:** deliverable explicitly notes early close due to detection; findings retained.

**Customer notification:** This *is* the customer notification — for true red team, the AO is the audience.

**Recovery:** Engagement state restored; OPSEC posture review for the next engagement.

**Post-incident review focus:** burn-risk table accuracy; OPSEC advisory threshold tuning; engagement plan adaptiveness.

**Tabletop spec:** simulate burn-risk advisory storm; verify operator reaction matches runbook.

---

## IR-10 — Customer-side IR fires during active engagement

**Severity:** Medium

**Trigger conditions:**
- Customer's own IR system declares an incident on infrastructure overlapping with engagement scope
- Customer's NOC requests engagement halt
- Customer-side legal/compliance hold issued

**First Responder.** Engagement operator + CSE.

**T+0 to T+15 minutes:**
1. Pause the engagement immediately (no debate).
2. Capture engagement state for handoff context.
3. Notify customer's IR commander; offer engagement audit chain as evidence source if relevant.
4. Confirm scope of customer's IR (asset overlap with engagement).

**Escalation:** Customer-side IR commander is in charge; auspex side supports.

**Investigation:**
- Is the customer's IR triggered by something auspex did, something else auspex didn't do, or unrelated?
- If overlap with engagement actions: provide audit chain rows for customer's IR analysis.
- Was the engagement masking signal that customer's IR needed?

**Mitigation:**
- Engagement remains paused until customer-side IR concludes or explicitly authorizes resumption.
- For unrelated incidents: routine wait for IR conclusion.
- For engagement-caused (e.g., we triggered an alert that looks like real threat): customer-side IR closes with attribution to engagement; lessons fed back.

**Customer notification:** Outbound from auspex side: status update at engagement pause. Customer's IR drives further communication.

**Recovery:** Engagement resumes after customer's explicit authorization.

**Post-incident review focus:** engagement-IR coordination protocol; attribution clarity in customer SOC during engagement.

**Tabletop spec:** customer-side IR exercise that overlaps with engagement scope; verify pause + evidence-handoff protocol.

---

## IR-11 — Operator workstation compromise during engagement

**Severity:** Critical

**Trigger conditions:**
- Operator workstation EDR alert with high-confidence compromise indicator
- Operator self-reports suspected compromise (theft, malware, etc.)
- Customer SOC observes anomalous activity from operator workstation

**First Responder.** Customer SOC + operator.

**T+0 to T+15 minutes:**
1. **Disconnect the operator workstation from network** (customer-side).
2. Revoke operator WebAuthn authenticator (IR-03 procedures apply).
3. Pause all engagements the operator was active on.
4. Capture workstation forensic image before remediation.
5. Notify customer's CISO + Thornveil CSE.

**Escalation:** Customer's CISO + customer-side IR + Thornveil CSE simultaneously.

**Investigation:**
- Cross-reference workstation EDR with operator's auspex audit activity.
- Determine compromise window with high confidence (start and end timestamps).
- Identify all commitment receipts signed during compromise window.
- Determine whether any cred-store handles were resolved through the workstation during compromise window.

**Mitigation:**
- Operator's audit history during compromise window flagged.
- Affected engagements' actions during compromise window reviewed for rollback.
- Customer-side rotation of any credentials harvested during compromise window.
- Workstation re-imaged or replaced.
- New authenticator issued after operator re-vetted.

**Customer notification:**
> "Operator [redacted] workstation suspected compromised at [timestamp]. Engagements [IDs] paused. Forensic and rollback review in progress; remediation report within 48 hours."

**Recovery:** Operator returns to service after re-vetting and workstation replacement. Engagements resume after action-review and any required rollback.

**Post-incident review focus:** workstation hygiene controls; EDR coverage; operator vetting process.

**Tabletop spec:** simulate workstation EDR alert; verify revocation + engagement pause + audit flag.

---

## IR-12 — Amendment authority verification failure (suspected impersonation)

**Severity:** High

**Trigger conditions:**
- `AmendmentAuthorityCheck` refused due to WebAuthn failure
- OOB callback verification failed
- Authority change amendment attempted without outgoing-AO transfer signature
- Customer self-reports unauthorized amendment proposal

**First Responder.** SOC analyst + CSE.

**T+0 to T+15 minutes:**
1. Capture the amendment proposal artifact.
2. Capture the identity verification failure details (WebAuthn signature, OOB callback log).
3. Identify the engagement; do not pause yet (no successful unauthorized change).
4. OOB-confirm with the original AO via SOW-listed phone whether they actually proposed the amendment.
5. Notify CSE + customer-side CISO.

**Escalation:** Customer-side CISO if confirmed impersonation attempt.

**Investigation:**
- Was the proposal source legitimate-but-misconfigured (AO from a new device that wasn't registered) or malicious (BEC-style)?
- Cross-reference proposer email/identity claim with customer's IdP records.
- Check customer-side email security tooling (DMARC, SPF, etc.) for related signals.

**Mitigation:**
- **Misconfiguration:** AO registers new authenticator; resubmits amendment.
- **Malicious:** customer-side BEC investigation; customer-side phishing awareness updates; amendment refused permanently with audit row noting impersonation attempt.

**Customer notification:**
> "Auspex amendment authority verification failed for engagement [ID] at [timestamp]. Original AO contacted via OOB channel; impersonation attempt [confirmed/refuted]. Audit chain captures the refusal."

**Recovery:** Engagement continues; impersonation attempt itself is an artifact of the engagement.

**Post-incident review focus:** AO communication channels security; OOB callback completeness; customer-side phishing posture.

**Tabletop spec:** synthetic amendment with mismatched identity; verify refusal and OOB callback flow.

---

# Post-incident review

Every Critical or High incident requires a post-incident review (PIR) within 14 days of resolution.

## PIR template

```
INCIDENT-ID: IR-[YYYYMMDD]-[seq]
TITLE: [short description]
SEVERITY: Critical | High | Medium | Low
DETECTED_AT: ISO timestamp
RESOLVED_AT: ISO timestamp
DURATION: hours

AFFECTED ENGAGEMENTS: [list]
AFFECTED CUSTOMERS: [list, if cross-customer]

TIMELINE:
- T+0:00  [event]
- T+0:05  [event]
- ...

ROOT CAUSE:
[What actually happened, derived from investigation. Avoid blame; focus on conditions.]

CONTRIBUTING FACTORS:
[Conditions that made the incident possible or worse.]

DETECTION:
- How was the incident detected?
- Could it have been detected sooner?

CONTAINMENT:
- What stopped the impact from spreading?
- Was containment timely?

RECOVERY:
- How was service restored?
- Was there data loss / customer impact?

LESSONS LEARNED:
- What goes into our runbooks?
- What goes into the threat model?
- What process changes are warranted?

ACTION ITEMS:
- [Owner] [Action] [Due]

CUSTOMER COMMUNICATIONS:
[Reference to customer-facing notification(s); summary of customer feedback]
```

PIRs are reviewed in the next quarterly hardening review. Action items are tracked to completion.

---

# Tabletop exercises

Quarterly cadence. One runbook exercised per quarter, rotating. Each exercise:

1. **Scenario brief** — IC reads scenario to participants
2. **Simulated alert** — synthetic alert fired (or imagined)
3. **Walkthrough** — participants execute the runbook step-by-step
4. **Variations** — IC introduces complications (e.g., customer SOC unavailable, operator on PTO)
5. **Hot-wash** — what worked, what didn't, runbook updates needed
6. **Documented** — exercise summary retained for compliance audit

Required exercise scenarios at minimum once every 12 months:
- IR-01 (Audit chain verification failure)
- IR-02 (Sandbox escape attempt)
- IR-03 (Operator account compromise)
- IR-08 (Out-of-scope tool call)
- IR-11 (Operator workstation compromise)

Other runbooks rotated through over a 24-month cycle.

---

# Customer notification templates

Notifications follow a consistent shape:

```
Subject: [AUSPEX-INCIDENT] [SEVERITY] [Brief description] — Engagement [ID]

[1-2 sentences: what happened, what we've done so far]

[Affected scope: engagement(s), data classes, customer-side action required]

[Timeline: when detected, when contained, when expected resolution]

[Customer action required: yes/no; if yes, specifics]

[Next update: timing, channel]

Reference: incident-id IR-[YYYYMMDD]-[seq]
Contact: [CSE name] — [email]
```

Templates per severity:

- **Critical**: same-day initial notification + 4-hour cadence updates until resolution
- **High**: 24-hour initial + daily updates until resolution
- **Medium**: notification at resolution + post-incident summary
- **Low**: quarterly bulletin entry

---

# Alert class → runbook mapping

| Alert class (from operator-hardening) | Runbook |
|---|---|
| Audit verification failure | IR-01 |
| Sandbox escape attempt | IR-02 |
| Identity anomaly | IR-03 |
| Inference egress violation | IR-04 |
| Update signature mismatch | IR-05 |
| HITL refusal pattern | IR-09 (likely engagement detection signal) |
| Engagement amendment failure | IR-12 |
| Resource exhaustion | (no runbook — handled in engineering on-call rotation) |
| Cred-store anomaly | IR-06 |
| Cleanup verification stuck | IR-07 |
| Out-of-scope tool execution | IR-08 |
| Customer-side IR active | IR-10 |
| Operator workstation compromise | IR-11 |

---

This document is versioned with the platform. New runbooks added as new incident classes emerge from operations or tabletop exercises. Existing runbooks updated as lessons learned accumulate. PRs welcome.
