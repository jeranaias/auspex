# Export Controls

> Auspex contains technology subject to U.S. export controls. This document is operational guidance, not legal advice. Engage qualified export-control counsel before any non-U.S. transfer.

## Applicable regulations

- **Export Administration Regulations (EAR).** 15 CFR §§ 730–774. Bureau of Industry and Security (BIS), U.S. Department of Commerce.
- **Wassenaar Arrangement.** Multilateral export control regime. The U.S. implements via EAR.
- **International Traffic in Arms Regulations (ITAR).** 22 CFR §§ 120–130. Likely not applicable to most auspex components, but assessment required for any component developed under defense-articles contract.

## Likely classifications

Penetration-testing software historically falls under the EAR with potential classification under ECCN 4D004 ("software designed or modified to perform" intrusion functions) and ECCN 4E001 ("technology" for the development of 4D004).

Wassenaar's "intrusion software" controls (15 CFR § 740.22) introduced specific licensing requirements for cybersecurity items, with substantial license exceptions for certain transfers.

Auspex components likely classifications:

| Component | Likely ECCN | Notes |
|---|---|---|
| Auspex platform (control plane, agents, orchestrator) | 4D004 | "Intrusion software" control likely applies |
| Tool wrappers (nmap, BloodHound, etc.) | 4D004 | Wraps existing tools; the tools themselves often have prior classifications |
| Signet | EAR99 likely; 5D002 possible due to crypto | Encryption-related software (HMAC); review needed |
| Mycelium | 5D002 likely (encryption); check AI controls | AI/ML software currently broadly EAR99-eligible but evolving |
| Knowledge fabric data (CVE, ATT&CK) | EAR99 / publicly available | Information from public sources |
| Customer engagement data | EAR99 / customer-controlled | Customer's data; their export classification |

**This is a preliminary assessment.** Final classifications require formal Commodity Classification Automated Tracking System (CCATS) submission or attorney-supervised self-classification.

## License exceptions and key concepts

### License Exception ENC

Most encryption software for "ancillary" cryptography use is eligible for License Exception ENC. Auspex's HMAC chain qualifies as ancillary; full TLS implementations qualify.

### License Exception ACE / TSU

Technology and Software Unrestricted exception applies to publicly available technology. Open-source signet may qualify.

### License Exception ENC-Restricted

For non-ancillary encryption / intrusion software, licenses may be required for non-Five-Eyes destinations.

### Deemed exports

Releasing technology or source code to a non-U.S. person within the U.S. constitutes an "export" under EAR. Particular care:

- Engineering hires from non-Five-Eyes countries require deemed-export analysis
- Cleared partners / customers — clearance level does not automatically authorize export to non-U.S. citizens with clearance
- Foreign nationals on visiting researcher arrangements

## Operational rules

### Customer/destination rules

- **Five Eyes (U.S., U.K., Canada, Australia, New Zealand).** Most transfers eligible for license exceptions; case-by-case licensing for high-tier offerings.
- **NATO allies.** License-required for some categories; case-by-case.
- **Embargoed destinations** (Cuba, Iran, North Korea, Syria, Crimea/Russia/Belarus subject to specific restrictions). No transfer.
- **Listed parties** (Specially Designated Nationals, Entity List, Unverified List). No transfer without specific license.
- **Military end-users / Military end-uses (China, Russia, Venezuela, Burma).** Restrictive. Specific MEU/MIU rules apply.

### Tier discipline

By default, auspex Federal Edition is U.S.-customer-only. Five-Eyes expansion requires:

1. CCATS classification confirmed
2. License exception confirmed or license obtained
3. Customer end-user statement (where required)
4. Re-export controls in customer agreement
5. Counsel sign-off per customer

Other allies: case-by-case licensing.

### Cloud and SaaS exports

Releasing functionality "in the cloud" to a non-U.S. person can constitute an export. We treat each cloud transaction as if shipping the software:

- Geo-blocking on cloud sign-up
- Customer attestation of end-user location
- IP-based filters as defense-in-depth (not sole control)

### Open-source components

Publicly available open-source components are generally not subject to EAR controls. Auspex's open-source modules (signet plugin pack, scope-as-code spec):

- Public GitHub publication satisfies "publicly available" criteria
- Technology in unpublished open-source pre-releases is *not* publicly available; treat as controlled

### Documentation and training

Documentation that describes how to use intrusion software is itself controlled "technology." Customer-facing operator manuals, training materials, and on-site training sessions all subject to export controls when delivered to non-U.S. persons.

## Customer agreement requirements

Every customer contract includes:

- Customer attestation: U.S. person status of users; will not re-export without authorization
- End-use limitation: authorized red team operations only
- No transfer to embargoed destinations
- Cooperation with export-control audits
- Pass-through of these terms to customer's authorized users

For non-U.S. customers, additional attestations and license-specific terms.

## Internal compliance program

- **Export Compliance Officer (ECO).** Designated by Phase 2; Compliance Lead by Phase 5.
- **Annual training.** All technical staff complete export-control training annually.
- **Pre-hire screening.** Citizenship status / deemed-export assessment for engineering candidates.
- **Customer deal review.** All non-U.S. opportunities reviewed by ECO + counsel before pursuit.
- **Open source release review.** Pre-publication ECO review of any new open-source artifact.
- **Visit reviews.** Foreign visitor / partner meetings subject to visit control plan.
- **Recordkeeping.** EAR § 762 record retention requirements.

## Wassenaar / intrusion software specific notes

The 2013 Wassenaar amendment on "intrusion software" was implemented in U.S. EAR in 2015 with significant adjustments. The current state:

- Auspex orchestrates intrusion software (per-tool wrappers); the orchestrator itself likely qualifies as a system that "controls" intrusion software
- Customer-owned C2 (Sliver, Mythic, Havoc) — operators bring their own; we don't ship implants
- Reporting and audit components likely separable into less-controlled categories
- Some auspex code may qualify for the "vulnerability disclosure" exception in 15 CFR § 740.22(c)(2) — case-by-case

## Specific precautions

- **No "deemed export" by accident.** Engineering meetings, code reviews, demo sessions involving non-U.S. persons require pre-clearance.
- **No on-prem demo recording going to non-U.S. customer's prospects.** Treat recordings as exports.
- **No "release to a foreign cloud."** AWS GovCloud / Azure Government for federal customers; commercial cloud per region-eligibility analysis.
- **Open-source vs commercial demarcation.** Clear public communication about what is open-source (auspex policy specs) vs commercial (auspex platform).

## What we will not do

- Sell to embargoed destinations or listed parties under any structure
- Sell to military end-users in restricted destinations regardless of structure
- Provide training in destinations where export of training "technology" requires license without license
- Allow re-export by customers without contractual pass-through

## What requires explicit ECO approval

- Any sale or pilot with a non-U.S. customer
- Any non-U.S. citizen engineering hire (deemed export analysis)
- Any new open-source release (publication-eligibility check)
- Any visit by non-U.S. persons to Thornveil facilities (visit control plan)
- Any conference presentation including controlled technology

## Counsel

Export-control counsel on retainer by Phase 1. Specific firm TBD; criteria:

- BIS practice
- ITAR cross-coverage
- Technology-controls expertise
- Federal-cyber industry experience

## Open questions

- **Software-as-a-Service vs install. classification implications.** Recommendation: counsel-supervised analysis early.
- **Cleared subcontractor relationships.** Many federal customers operate via integrators; export-control flow-down requires care.
- **Five-Eyes expansion timing.** Recommendation: Phase 8 at earliest; full ECO program in place.

---

**This document is operational guidance for the auspex team. It is not a legal opinion. Specific export questions go to counsel.**
