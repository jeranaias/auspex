# Customer Onboarding

> What a federal customer experiences from first conversation to first production engagement. Audience: customer-side platform leadership, customer success engineering, and Thornveil GTM.

This document is GTM-shaped. It describes the customer journey from procurement to operational steady state. For technical operations details inside that journey, see [operator-hardening.md](operator-hardening.md). For incident response see [incident-runbooks.md](incident-runbooks.md).

## The 90-day arc

Most federal customers progress through four phases over their first 90 days. Commercial customers often compress this to 45–60 days; cleared customers may stretch to 120+ days based on ATO timeline.

```
Day -45                Day 0                  Day 30                 Day 60                 Day 90+
    │                     │                      │                      │                      │
    ▼                     ▼                      ▼                      ▼                      ▼
[ Pre-engagement ]──>[ Deployment ]──>[ Pilot engagement ]──>[ Review & expand ]──>[ Steady state ]
```

Each phase has explicit entrance and exit criteria, customer-side and Thornveil-side responsibilities, and communication cadence.

## Phase 0 — Pre-engagement (day -45 to day 0)

Goal: confirmed scope, signed paperwork, confirmed deployment readiness.

### Customer-side activities

- **Champion identification.** A customer-side technical lead with authority to deploy and authority to operate. Typically Director of Detection Engineering, Lead of Cyber Mission Force Element, or comparable.
- **Sponsor identification.** Senior leader (CISO, O-6+ for DoD) who will sign the ATO and own customer-side accountability.
- **Use case alignment.** Specific engagement classes the customer plans to run: external pentest, internal pentest, red team, continuous validation, adversary emulation. Not a feature wish list — operational need.
- **ATO pathway selection.** Three options:
  1. Existing ATO accommodates auspex (rare; depends on ATO scope language)
  2. ATO amendment to add auspex as a sub-system (typical)
  3. New ATO with auspex as a primary system (high-touch deployments)
- **Procurement vehicle.** GSA Schedule 70, SEWP, ITES-SW2, CIO-CS, or direct contract. Influences timeline (GSA is fastest; direct contract slowest).
- **Deployment topology selection.** Single-host / enclave / federated / tactical edge per [01-ARCHITECTURE.md](01-ARCHITECTURE.md).
- **Pilot engagement scope.** Specific engagement to run during Phase 2; scope language drafted with customer's offensive-team lead.

### Thornveil-side activities

- **Discovery calls.** Customer success engineer + champion + sponsor; 4–6 hours total over 2–3 sessions.
- **Architecture pre-read.** [01-ARCHITECTURE.md](01-ARCHITECTURE.md) + [02-SCOPE-AS-CODE.md](02-SCOPE-AS-CODE.md) + [10-COMPLIANCE.md](10-COMPLIANCE.md) sent before the second discovery call. Customer's technical team reads ahead.
- **Compliance pre-read.** NIST 800-53 control mapping; FedRAMP status; DFARS-applicable evidence; CMMC artifacts. ATO-relevant subset only — full package later.
- **Demo in customer's lab environment.** Not Thornveil's demo environment. A customer-controlled, customer-monitored deployment of auspex showing scope-as-code → engagement → audit chain. Two-hour session typically.
- **SOW drafting.** Pilot pricing ($150K–$300K per engagement-set; see [12-GTM.md](12-GTM.md)). Pilot terms include explicit success criteria and conversion-to-enterprise option.
- **Pilot engagement scope co-authoring.** Thornveil offensive lead + customer offensive lead jointly write the pilot SOW.

### Phase 0 exit criteria

Customer cannot enter Phase 1 until:

- [ ] SOW signed (both parties)
- [ ] Authorization Letter signed by customer's AO
- [ ] ATO pathway confirmed and underway (not necessarily complete)
- [ ] Deployment topology selected and hardware/cloud capacity provisioned
- [ ] Customer's IdP integration plan confirmed (OIDC + WebAuthn)
- [ ] HSM availability confirmed for federal customers
- [ ] Customer success engineer assigned; communication channels established
- [ ] Customer-side IR contacts identified
- [ ] Initial operator roster identified with named individuals (typically 3–8 operators for pilot)

### Common stalls in Phase 0

- **ATO confusion.** Customer's ATO process unclear; sponsor doesn't know whether amendment or new ATO is appropriate. Resolution: Thornveil customer success engineer pairs with customer's compliance/ATO team to map.
- **Procurement vehicle delay.** Direct contract takes 3–6 months at federal scale. Resolution: prefer GSA / IDIQ vehicles; offer pilot under existing customer contract vehicle if available.
- **Sponsor not engaged.** Champion drives the work but sponsor doesn't show up to discovery calls; ATO sign-off becomes a blocker later. Resolution: insist on at least one sponsor session before Phase 1.

## Phase 1 — Deployment (day 0 to day 30)

Goal: production-ready auspex deployment in customer environment with first engagement created (but not yet executing).

### Customer-side activities

- **Provisioning.** VMs, network segments, storage, HSM, mycelium worker pool per topology spec.
- **Identity integration.** Customer's IdP federated to auspex control plane; WebAuthn enrollment for each operator.
- **Initial key ceremony.** HSM-backed master key generated under customer custody (quorum 2-of-3 typical for federal).
- **Operator workstation provisioning.** Each operator workstation set up per [operator-hardening.md](operator-hardening.md) workstation hygiene requirements.
- **Customer SOC integration.** Telemetry exports configured; alert rules deployed; SOC analyst training on auspex alert classes.
- **First engagement creation.** Pilot engagement scope compiled to `engagement.signet.yaml`; reviewed; signed.

### Thornveil-side activities

- **Customer success engineer (CSE) on-site or near-real-time.** Two weeks of intensive support during deployment. CSE is at customer's facility (or persistent video presence) during deployment week.
- **Operator training.** 2-day workshop for the operator roster: architecture overview, scope-as-code, agent envelopes, HITL workflows, evidence handling, incident response basics.
- **Platform engineering pairing.** Thornveil platform engineer pairs with customer's deployment engineer through provisioning and validation.
- **Hardening review.** Pre-engagement walk-through of [operator-hardening.md](operator-hardening.md) checklist with customer's platform team.
- **Tabletop exercise.** Run IR-01 (audit chain verification failure) tabletop with customer's IR team to validate runbook reaches the right people in the right order.

### Phase 1 exit criteria

Customer cannot run a pilot engagement until:

- [ ] Auspex deployed and self-tests pass
- [ ] All operator workstations enrolled with WebAuthn
- [ ] Customer SOC ingesting auspex telemetry
- [ ] Audit chain integrity test passes (synthetic engagement creates verifiable chain)
- [ ] Sandbox isolation tests pass (per operator-hardening Sandbox configuration validation section)
- [ ] First engagement policy compiled and signed
- [ ] Operator training complete; operators sign attestation
- [ ] Tabletop exercise complete; runbook validated
- [ ] Customer's incident response runbooks aligned with [incident-runbooks.md](incident-runbooks.md)
- [ ] Customer's CISO/sponsor reviewed deployment posture and signed off

### Common stalls in Phase 1

- **HSM integration delay.** Customer's HSM team is overloaded; key ceremony slips. Resolution: reserve HSM ceremony slot at Day 0; CSE works ahead with customer's HSM team during Phase 0.
- **Identity federation gaps.** Customer's IdP doesn't support all required claims; WebAuthn enrollment fails for some operators. Resolution: pre-deployment IdP test with sample operator account.
- **Telemetry overwhelms SOC.** Customer SOC drowns in initial telemetry volume. Resolution: telemetry tiering at deployment; SOC tunes to their alert capacity over the first week.
- **Operator roster changes.** Operators leave/join during deployment; training has to repeat. Resolution: lock operator roster 2 weeks before training; mid-cycle additions wait for next cohort.

## Phase 2 — Pilot engagement (day 30 to day 60)

Goal: pilot engagement executes end to end; deliverable produced; customer accepts deliverable.

### Customer-side activities

- **Engagement execution.** Operators run the pilot engagement against the customer's pre-agreed scope. CSE supports through the engagement.
- **Daily check-ins** (15-min standup) between operator team + CSE for first week, every other day in week 2, weekly thereafter.
- **HITL approvals.** Customer's designated HITL approvers exercise commitment receipts. Federal customers often staff this with a duty officer rotation.
- **Engagement-side IR drills.** At least one engagement-related IR scenario rehearsed (e.g., burn-risk advisory storm).
- **Deliverable acceptance.** Customer reviews the engagement deliverable; signs off or requests revisions. See [09-REPORTING-AND-EVIDENCE.md](09-REPORTING-AND-EVIDENCE.md) for deliverable structure.

### Thornveil-side activities

- **CSE on-call** through the engagement. Response time < 30 min business hours, < 2 hours after-hours.
- **Engineering on-call** for any platform issues. Response time < 1 hour for High-severity issues.
- **Mid-engagement review** with customer's offensive team lead and CSE; what's working, what isn't.
- **End-of-engagement review** with customer's offensive team lead, CSE, and Thornveil delivery lead. Lessons feed forward.
- **Deliverable review** with customer's stakeholders. Walk through findings, evidence chain, audit trail. Address any deliverable revisions.

### Phase 2 exit criteria

Customer enters Phase 3 when:

- [ ] Pilot engagement closed with `closed` state in audit chain
- [ ] All `cleanup_required` rows verified
- [ ] Deliverable accepted by customer (signed acceptance receipt)
- [ ] No outstanding incidents from the engagement
- [ ] Audit chain end-to-end verification passes
- [ ] Lessons-learned doc produced jointly

### Pilot success criteria (separate from exit criteria)

Defined in the SOW; typical examples:

- Engagement completed within scope without OOS incidents
- N findings authored at quality acceptable to customer
- Audit chain admissible by customer's compliance auditor
- HITL latency within engagement SLA
- Operator team rates the platform as production-acceptable

These determine whether the customer converts to enterprise (Phase 3+) or pauses for additional pilots.

### Common stalls in Phase 2

- **HITL latency exceeds budget.** Customer's HITL approvers slow to respond; engagement loses time. Resolution: pre-authorized HITL bundles for predictable patterns; explicit duty rotation.
- **Operator confidence gap.** Operators trained on architecture but not yet fluent; productivity below target. Resolution: pair Thornveil offensive engineer with customer operators for first 2 weeks of engagement.
- **Customer's blue team reactive.** Customer SOC overreacts to engagement-sourced telemetry. Resolution: pre-engagement coordination between customer offensive lead and customer blue team lead; engagement window pre-announced if appropriate.
- **Findings dispute.** Customer disputes finding severity or accuracy. Resolution: structured review with customer's technical lead; revise finding if warranted; document customer perspective if not.

## Phase 3 — Review and expand (day 60 to day 90)

Goal: convert from pilot to ongoing operations; expand scope appropriately.

### Customer-side activities

- **Pilot retrospective.** Customer's leadership reviews pilot results against pilot success criteria. Goes / no-go decision for conversion.
- **Enterprise license negotiation** (if go). Pricing tier selected from [12-GTM.md](12-GTM.md). Multi-year terms typical.
- **Engagement program planning.** What does the customer's quarterly / annual engagement schedule look like? Internal pentests, external pentests, red teams, continuous validation.
- **Operator team scaling.** Additional operators trained; operator workstation provisioning extended.
- **Customer SOC tuning.** Alert rules refined based on Phase 2 experience; false-positive rate target met.

### Thornveil-side activities

- **Customer success transition.** From deployment-intensive Phase 1/2 to operational-cadence Phase 3+. CSE rotates to a "1:N" support model where N depends on customer tier.
- **Quarterly review cadence established.** Operator hardening review (per operator-hardening) anchored.
- **Joint roadmap session.** Customer's needs feed into auspex's product roadmap; commitments documented.
- **Customer reference status discussion.** Is the customer willing to be a reference for prospective customers? (Optional; never assumed.)

### Phase 3 exit criteria

Customer reaches steady state when:

- [ ] Enterprise license signed (or pilot extended for additional engagements)
- [ ] Operator team at target size
- [ ] Quarterly review cadence active
- [ ] First post-pilot engagement completed
- [ ] Customer SOC alert FP rate within target
- [ ] Customer-facing CSE relationship established at 1:N support shape

### Common stalls in Phase 3

- **Conversion delay due to budget cycle.** Pilot ends mid-fiscal-year; customer can't sign enterprise contract immediately. Resolution: pilot extension at pilot pricing until budget alignment.
- **Operator roster scaling friction.** New operators trained but workstation provisioning lags. Resolution: customer-side provisioning capacity planning at Phase 1.
- **Roadmap gap.** Customer needs feature not on auspex roadmap; conversion conditioned on commitment. Resolution: clear commitment vs aspiration distinction; customer accepts with eyes open or pauses.

## Phase 4+ — Steady state

Quarterly cadence:

- Hardening review (per [operator-hardening.md](operator-hardening.md))
- Engagement program review
- Joint roadmap update
- IR tabletop (per [incident-runbooks.md](incident-runbooks.md))

Annual:

- Compliance audit (3PAO, ISO surveillance, etc.)
- License renewal review
- Customer reference / case study refresh (if applicable)

CSE-to-customer ratio: 1:3 in early steady state; 1:5 once customer team reaches full operational fluency.

## Customer roles and responsibilities

| Role | Customer-side | Responsibility |
|---|---|---|
| **Sponsor** | CISO / O-6+ / equivalent | ATO sign-off; budget authority; senior stakeholder |
| **Champion** | Director of Detection Engineering / CMF Element Lead / equivalent | Day-to-day technical lead; operational decisions |
| **AO (Authorizing Official)** | Designated per ATO | Signs engagement policies; approves amendments outside superset |
| **Platform engineer** | Customer-side IT/platform team | Deployment, networking, storage, HSM integration |
| **SOC analyst** | Customer SOC | Auspex telemetry consumption; alert response |
| **Compliance lead** | Customer compliance/audit team | ATO maintenance; auditor liaison |
| **Operator(s)** | Customer's offensive team | Engagement execution; commitment receipts |
| **HITL approvers** | Designated per engagement | Higher-tier tool call approvals |
| **IR commander** | Customer IR / SOC leadership | Incident response per [incident-runbooks.md](incident-runbooks.md) |

## Thornveil-side roles

| Role | Responsibility |
|---|---|
| **Customer Success Engineer (CSE)** | Primary customer-facing relationship; deployment lead; ongoing operational support; quarterly reviews |
| **Delivery Lead (Phase 0–2)** | SOW + pilot engagement coordination |
| **Platform Engineer (Phase 1)** | Deployment pairing |
| **Offensive Engineer (Phase 1–2)** | Operator pairing during pilot engagement |
| **Compliance Lead (Phase 0+)** | ATO support; compliance evidence delivery |
| **Account Executive (Phase 0, Phase 3)** | Procurement; pricing; commercial relationship |
| **Engineering on-call (Phase 1+)** | Platform issue response |
| **Security on-call (Phase 1+)** | Incident response per [incident-runbooks.md](incident-runbooks.md) |

## Communication cadence

| Phase | Customer ↔ CSE | Customer ↔ Thornveil leadership |
|---|---|---|
| Phase 0 | 2× weekly (discovery cadence) | Once at SOW signature |
| Phase 1 (deployment) | Daily for first 2 weeks; 3× weekly remainder | Once at deployment go-live |
| Phase 2 (pilot) | Daily standup first week; every other day week 2; weekly thereafter | Mid-engagement review; deliverable review |
| Phase 3 (transition) | Weekly | Conversion decision meeting |
| Phase 4+ (steady state) | Weekly business hours; quarterly deep-dive | Annual roadmap session |

Off-cadence escalation per [incident-runbooks.md](incident-runbooks.md). Customer can break cadence at any time without penalty.

## Common questions from federal customers

**Q: Can we run auspex without internet egress?**
A: Yes, IL5+ deployments are local-first via mycelium. See [05-MYCELIUM-INTEGRATION.md](05-MYCELIUM-INTEGRATION.md). Updates via approved transfer; KB freshness tracked explicitly.

**Q: Can we use our existing FedRAMP-authorized cloud?**
A: Yes, for IL2/IL4. We deploy auspex on AWS GovCloud, Azure Government, Oracle Cloud for Government per customer preference.

**Q: Who owns the engagement evidence?**
A: Customer owns evidence, audit chain, all deliverables. Thornveil never has access to engagement contents in production deployments.

**Q: What happens if Thornveil goes out of business?**
A: Source code escrow agreement available for federal customers. Customer's deployment remains operational; updates pause until customer takes over maintenance or finds alternative. Audit chain continuity preserved.

**Q: Can we customize the agents?**
A: Custom prompts and custom risk-tier configurations: yes, per engagement. Custom agents (new specialist roles): plan-grade conversation; Phase 5+ feature. Custom signet checks: yes, via the plugin SDK.

**Q: What's our exit if the platform doesn't fit?**
A: Pilot terms include explicit non-conversion option; you walk away with the pilot deliverable, audit chain, and any custom configurations. Enterprise license includes data portability commitments.

**Q: How is auspex updated in our enclave?**
A: Online for non-classified; approved transfer for IL5+. Per [operator-hardening.md](operator-hardening.md) Update channel verification section.

**Q: Can our blue team see what auspex does in real time?**
A: Yes — operational telemetry flows to your SOC. Engagement evidence (scope, findings, raw output) does NOT flow to SOC by default; it's engagement-scoped. Per [operator-hardening.md](operator-hardening.md) Customer SOC integration section.

**Q: How does auspex differ from XBOW / NodeZero / Pentera?**
A: See [14-COMPETITION.md](14-COMPETITION.md) for full teardown. One-line: capability is competitive; the differentiator is governance — signet gating, scope-as-code, audit chain, and on-prem inference for IL5.

**Q: What's the ATO timeline?**
A: Typically 3–6 months for ATO amendment; 9–18 months for new ATO. Thornveil's compliance lead supports throughout. We have customer-success-led playbooks for both pathways.

## Common gotchas

These are the unstated friction points that surprise customers if not surfaced:

- **HSM ceremony coordination.** Federal HSM teams are a bottleneck. Reserve early.
- **WebAuthn authenticator distribution.** YubiKey procurement and distribution for cleared facilities takes 4–8 weeks.
- **SOC alert tuning.** Initial telemetry volume looks alarming until tuned. Plan for 2 weeks of tuning during Phase 1.
- **Operator workstation policy.** Customer's workstation policy may conflict with operator-hardening requirements (e.g., no personal apps). Reconcile early.
- **Deliverable format expectations.** Customer's existing finding format may not match auspex's federal_pdf default. Customer-format export needs configuration.
- **HITL approver staffing.** "We'll use the duty officer" sounds easy until the engagement runs nights and weekends. Plan duty rotation explicitly.
- **Engagement scope ambiguity at signing.** SOW phrasing ambiguous about edge cases (e.g., "all subsidiaries" — does that include just-acquired subsidiary?). Operator-initiated amendment workflow handles this in flight, but Phase 0 review surfaces most ambiguity.
- **Mycelium model selection.** Default Gemma-4 is excellent for routine workloads but customers occasionally want frontier-cloud for highest-stakes reasoning. Per-engagement permissible_inference_tiers flexible.

## Reference: phase entry/exit checklists

For each phase, the entry/exit checklist is reproduced here for one-page reference (see phase sections above for full context):

### Phase 0 → Phase 1

- [ ] SOW signed
- [ ] Authorization Letter signed
- [ ] ATO pathway underway
- [ ] Topology selected; capacity provisioned
- [ ] IdP plan confirmed
- [ ] HSM availability confirmed (federal)
- [ ] CSE assigned; channels established
- [ ] IR contacts identified
- [ ] Operator roster identified

### Phase 1 → Phase 2

- [ ] Auspex deployed; self-tests pass
- [ ] WebAuthn enrolled for all operators
- [ ] SOC ingesting telemetry
- [ ] Audit chain integrity test passes
- [ ] Sandbox isolation tests pass
- [ ] First engagement signed
- [ ] Operator training complete
- [ ] Tabletop exercise complete
- [ ] Customer IR runbooks aligned
- [ ] Sponsor sign-off on deployment posture

### Phase 2 → Phase 3

- [ ] Pilot engagement closed
- [ ] Cleanup verified
- [ ] Deliverable accepted
- [ ] No outstanding incidents
- [ ] Audit chain verifies
- [ ] Lessons-learned doc produced

### Phase 3 → Phase 4+

- [ ] Enterprise license signed (or pilot extended)
- [ ] Operator team at target size
- [ ] Quarterly review cadence active
- [ ] First post-pilot engagement completed
- [ ] SOC FP rate within target
- [ ] CSE relationship at 1:N steady state

---

This document is updated based on customer feedback after each onboarding. Your CSE is the channel for input. The 90-day arc is a working model, not a contractual commitment; specific customer timelines vary.
