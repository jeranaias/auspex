# Security Policy

## Reporting

Report security vulnerabilities in auspex to:

- **Email:** security@thornveil.ai
- **PGP key:** TBD (published Phase 1)

Use the email subject line: `[AUSPEX-VULN] <one-line summary>`.

For high-severity issues, indicate severity in the subject and we will acknowledge within 24 hours. Standard issues are acknowledged within 5 business days.

**Do not** open public issues for security vulnerabilities. Public issues for security topics are closed without comment.

## Scope

In scope for vulnerability reports:

- Auspex platform (control plane, agents, orchestrator, wrappers)
- Auspex-specific signet plugins
- Auspex-deployed mycelium configurations and integration code
- Documentation that, if followed, leads to insecure configuration
- Build pipeline / supply chain weaknesses

Out of scope:

- Vulnerabilities in upstream signet (report to signet's security policy)
- Vulnerabilities in upstream mycelium (report to mycelium's security policy)
- Vulnerabilities in third-party tools wrapped by auspex (report to those tools' projects)
- Customer-environment vulnerabilities (those are *the engagement*, not platform vulnerabilities)
- Social engineering of Thornveil personnel
- Physical security
- Findings requiring an attacker who already has full operator credentials

## Severity

We use a CVSS v3 / v4 score with adjustment for engagement-context impact:

- **Critical (9.0+):** Audit chain forgery; cross-engagement data leak; remote code execution on the control plane; HITL bypass.
- **High (7.0–8.9):** Per-engagement scope bypass; operator impersonation; unauthorized tool execution; signet check bypass.
- **Medium (4.0–6.9):** Information disclosure; denial of service against an engagement; non-load-bearing redaction failures.
- **Low (<4.0):** Cosmetic issues; non-impactful information leaks.

## Patch SLA

| Severity | Acknowledgment | Patch development | Customer notification |
|---|---|---|---|
| Critical | 24 hours | 72 hours | Same day on confirmed exploit |
| High | 5 days | 14 days | Customer notification at patch release |
| Medium | 5 days | 30 days | Quarterly security bulletin |
| Low | 5 days | Next quarterly release | Quarterly security bulletin |

## Coordinated disclosure

We follow coordinated disclosure with a default 90-day window from acknowledgment to public disclosure. Reporters who request alternate timelines (longer for high-impact, shorter for already-public) are accommodated case-by-case.

## Bug bounty

A formal bounty program is targeted for Phase 4. Until then, we offer:

- Acknowledgment and credit (when desired) in the security advisory
- Auspex swag + a thank-you letter
- Direct introductions to our team for reporters interested in roles or partnerships

## Hall of fame

A maintained list of researchers who have responsibly disclosed valid issues, by their preference for attribution.

## Hardening guidance for operators

Customers receive operator-specific hardening guidance:

- Per-engagement HMAC key rotation procedures
- Sandbox configuration validation
- Network segmentation recommendations
- Operator credential management (WebAuthn, MFA enforcement)
- Audit chain offsite anchoring
- Customer SOC integration patterns (telemetry exports)

This guidance ships in [`docs/operator-hardening.md`](docs/operator-hardening.md).

## Compliance reporting

For customers requiring compliance evidence:

- SBOM per release (CycloneDX format)
- Cryptographic module inventory (FIPS 140 validation status per component)
- Annual penetration test summary (third-party redacted)
- Quarterly internal red team summary
- SOC 2 Type II report (Phase 3+)
- ISO 27001 certificate (Phase 4+)

Compliance reports available to customers under NDA.

## Update channel integrity

- All releases signed via cosign with Sigstore.
- SLSA build provenance (level 3 target by Phase 3).
- SBOMs published per release.
- Reproducible builds where dependency state allows.
- Update channel TLS-pinned in customer deployments.
- Air-gapped customers receive offline update bundles via approved transfer; bundles include integrity manifests verified against published artifacts.

## Customer incident notification

In the event of a security incident affecting customer deployments:

- Same-day notification on confirmed exploit
- Public security advisory (CVE-tracked)
- Customer-facing webinar / Q&A
- Transparency post-mortem within 30 days of resolution
- Where customer audit chains are affected: replay-verification support

## Internal security

- **All commits signed.** No unsigned commits accepted to main.
- **Two-factor required.** Github, build infrastructure, customer-deployment access.
- **Build pipeline access.** Hardware-token-protected; access logged.
- **Code review.** All changes reviewed by at least one other engineer; security-relevant changes by two.
- **Annual third-party penetration test.** Of auspex itself, scope including the build pipeline.
- **Quarterly internal red team.** Auspex used to test Auspex's own deployment posture.

## What we don't do

- Mass scanning of public networks "to test our scanners"
- Engagement against any third-party network without authorization
- Maintaining a database of zero-day exploits beyond engagement-validated CVE references
- Selling or sharing vulnerability information to brokers
- Bypassing customer's incident response procedures during engagements

## Contact

- Security reports: security@thornveil.ai
- General contact: hello@thornveil.ai
- For active engagement incidents: customer's contracted CSE contact
