# 10 — Compliance

> The federal market does not pay for "we tried to be secure." It pays for documented, audited, ATO-eligible.

## Target compliance posture

| Standard | Target | Phase |
|---|---|---|
| NIST SP 800-53 Rev 5 | Aligned for moderate-impact (with high-impact path) | Phase 0 |
| NIST SP 800-171 | DFARS-eligible for handling CUI | Phase 0 |
| FedRAMP Moderate | ATO under one customer's package | Phase 5 |
| FedRAMP High | Path documented; achieved with second customer | Phase 7 |
| DoD IL5 | One customer enclave certified | Phase 6 |
| DoD IL6 | Documented path; achieved with FFRDC partner | Phase 8 |
| CMMC Level 2 | Auspex meets Level 2 controls (DIB customer requirement) | Phase 1 |
| CMMC Level 3 | Documented mappings; assessor-ready | Phase 5 |
| ISO 27001 | Achieved | Phase 4 |
| SOC 2 Type II | Achieved | Phase 3 |

## NIST 800-53 Rev 5 control mapping

The platform has direct mappings to a substantial subset of 800-53 controls. The full mapping ships as a separate compliance artifact (`compliance/nist-800-53-rev5-mapping.yaml`); high-leverage controls are summarized below.

### AC — Access Control

- **AC-2 Account Management**: Engagement-scoped accounts via signet's owner resolution; expiry per engagement window.
- **AC-3 Access Enforcement**: Capability-bounded execution at every tier. Signet ADMISSION + COMMITMENT.
- **AC-4 Information Flow Enforcement**: ClassificationGateCheck enforces information flow across classifications.
- **AC-6 Least Privilege**: Per-agent risk envelopes; agents cannot exceed their declared tier.
- **AC-17 Remote Access**: Operator access via WebAuthn-bound sessions; commitment receipts for high-tier ops.

### AU — Audit & Accountability

- **AU-2 Event Logging**: Every consequential action produces an audit row.
- **AU-3 Content of Audit Records**: Audit row schema covers required content per 800-53 AU-3.
- **AU-7 Audit Record Reduction & Report Generation**: Native report generation from audit chain.
- **AU-9 Protection of Audit Information**: HMAC chain prevents undetected tampering. Append-only WORM-eligible storage backend.
- **AU-10 Non-Repudiation**: Per-action signed receipts with caller identity binding.
- **AU-11 Audit Record Retention**: Per-engagement retention configured in policy.
- **AU-12 Audit Record Generation**: Automatic, signet-driven, no agent involvement in audit production.

### CA — Assessment, Authorization, & Monitoring

- **CA-2 Control Assessments**: Auspex itself is the assessment platform; we eat our own dog food on customer auspex deployments.
- **CA-7 Continuous Monitoring**: Per-engagement metrics + Thornveil-side platform monitoring.
- **CA-8 Penetration Testing**: This is the platform's reason for existence.

### CM — Configuration Management

- **CM-2 Baseline Configuration**: Engagement compiled policy is baseline.
- **CM-3 Configuration Change Control**: Policy revs require operator commitment receipts.
- **CM-7 Least Functionality**: Wrappers expose minimum tool surface; per-engagement enable/disable.
- **CM-8 System Component Inventory**: SBOM per release; CycloneDX format; signed.

### IA — Identification & Authentication

- **IA-2 Identification & Authentication (organizational users)**: WebAuthn-bound operator identity; OIDC for SSO.
- **IA-3 Device Identification**: SPIFFE/SPIRE for service-to-service.
- **IA-5 Authenticator Management**: Per-engagement credential rotation; cred-store TTL enforcement.

### IR — Incident Response

- **IR-4 Incident Handling**: Engagement state machine includes `paused → incident_review → resumed | aborted`.
- **IR-6 Incident Reporting**: Customer-facing incident notification SLAs in engagement contract.
- **IR-9 Information Spillage Response**: ClassificationDriftCheck fires; engagement enters spillage protocol.

### RA — Risk Assessment

- **RA-3 Risk Assessment**: Engagement output is itself a risk assessment.
- **RA-5 Vulnerability Monitoring & Scanning**: Continuous validation use case; phase 8 SKU.

### SA — System & Services Acquisition

- **SA-8 Security & Privacy Engineering Principles**: Architecture reflects defense-in-depth, fail-closed, least-privilege.
- **SA-11 Developer Testing & Evaluation**: CI test corpus per wrapper; signet checks have unit and integration tests.
- **SA-15 Development Process, Standards, & Tools**: Signed commits; SBOM; reproducible builds.
- **SA-22 Unsupported System Components**: Wrapper deprecation lifecycle.

### SC — System & Communications Protection

- **SC-7 Boundary Protection**: Per-engagement sandboxes; egress allowlists.
- **SC-8 Transmission Confidentiality & Integrity**: mTLS everywhere internal; TLS 1.3 external.
- **SC-12 Cryptographic Key Establishment**: Per-engagement HMAC keys; HSM-backed master keys.
- **SC-13 Cryptographic Protection**: FIPS 140-2 / 140-3 validated cryptographic modules.
- **SC-28 Protection of Information at Rest**: Encrypted storage; per-engagement keys.

### SI — System & Information Integrity

- **SI-3 Malicious Code Protection**: Wrapper sandboxing; static analysis on tool chain dependencies.
- **SI-4 System Monitoring**: OPSEC agent (Sentinel) provides advisory monitoring.
- **SI-7 Software, Firmware, & Information Integrity**: Signed binaries; SBOM; cryptographic verification of evidence bundles.
- **SI-10 Information Input Validation**: All agent output passes signet INSPECTION.
- **SI-11 Error Handling**: Fail-closed errors; no information disclosure in errors to caller.

## DoD Impact Levels

### IL2 — UNCLASS

- Default deployment posture for commercial customers
- Cloud-acceptable for inference (with rigrun routing)
- Customer-controlled storage

### IL4 — UNCLASS / CUI

- DoD enclave deployment
- Cloud inference must be FedRAMP-Moderate authorized (Anthropic Gov, OAI Azure Gov)
- DFARS 252.204-7012 compliance required

### IL5 — Sensitive UNCLASS / CUI / NSS

- Customer enclave deployment, mycelium inference required
- No outbound traffic from engagement workspace
- Per-engagement HSM-backed keys
- Audit chain anchored to enclave WORM storage

### IL6 — SECRET

- Same as IL5 with additional cleared-personnel and physical security requirements
- Achieved via FFRDC or DoD partner; not direct sale

### IL7 — TS/SCI

- Future. Same architecture; cleared-facility deployment.

## FedRAMP path

FedRAMP achievement via "Auspex Federal Edition" — a packaged offering that:

- Deploys to FedRAMP-Moderate-authorized infrastructure (initially via partner; eventually our own ATO)
- Bundles operator identity (FedRAMP-Moderate IdP)
- Bundles inference (Anthropic Gov / OAI Azure Gov for shared cloud; mycelium for local)
- Bundles audit storage (immudb on FedRAMP-Moderate infrastructure)

ATO sponsorship: pursue 3PAO assessment through the customer's package first (faster than direct), promote to Joint Authorization Board (JAB) once 5+ federal customers consume.

## CMMC Level 2 / 3

CMMC Level 2 controls largely overlap with NIST 800-171, which derives from 800-53. The compliance mapping covers both.

CMMC Level 3 adds the NIST SP 800-172 enhanced security requirements. Auspex's architecture supports Level 3:

- **3.13.4** (Cryptographic protection of CUI in transit and at rest): met
- **3.14.7** (Identification of unauthorized use): Sentinel + audit chain
- **3.14.10** (Threat hunting integration): customer-side responsibility, but auspex output feeds it directly via SARIF

## ISO 27001

Targeted for Phase 4. Standard ISO controls — organizational maturity, dev process, vendor management. Required for many regulated commercial customers. Cost: ~$50–80K for assessment + ongoing surveillance.

## SOC 2 Type II

Targeted for Phase 3. Type I in Phase 2 (point-in-time), Type II Phase 3 (over period). Required for most enterprise commercial customers.

## DFARS 252.204-7012

Required for any DoD contract handling CUI. Auspex meets DFARS requirements when deployed in customer's DFARS-compliant environment. Auspex's own SaaS offering is DFARS-compliant via FedRAMP-Moderate path.

## Audit & evidence requirements specific to auspex

Some compliance regimes require capabilities directly relevant to what auspex *does*, not just how it operates:

- **CMMC RA.L3-3.11.6** (red team exercises): auspex output is the artifact.
- **NIST 800-53 CA-8** (penetration testing): auspex output is the artifact.
- **DoD CMA Operations** (under CIO Directives): auspex's audit chain is the operations log.
- **SP 800-115** (Technical Guide to Information Security Testing): auspex methodology aligns.

## Compliance documentation pipeline

Per release:

1. **SBOM** generated, signed, archived
2. **Control mapping** updated for any new features
3. **Cryptographic module inventory** updated (FIPS 140 validation status)
4. **Threat model** revisited
5. **Penetration test of auspex itself** (we engage a third-party annually)
6. **Vulnerability disclosure** updated per [SECURITY.md](../SECURITY.md)

Annual:

- **External SOC 2 / ISO surveillance**
- **3PAO interim assessment** (for FedRAMP-authorized customers)
- **Compliance package refresh**

## Compliance staffing implication

By Phase 5 we need a dedicated compliance lead. By Phase 7, a compliance team of 2–3 (FedRAMP, customer ATO support, ongoing assessment liaison). This is non-negotiable for federal scale.

## Open questions

- **FedRAMP path: build or partner.** Recommendation: partner initially (sponsor ATO), build by Phase 7.
- **CMMC path: self-assess or 3PAO.** Recommendation: 3PAO from Phase 4 onward; required for DIB sales.
- **ISO 27001 vs NIST CSF emphasis.** Both useful, different audiences. Recommendation: ISO 27001 for commercial international, NIST CSF for federal — no mutually-exclusive choice.
