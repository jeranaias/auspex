# Thornveil Platform — One Reasoning Core, A Family of Federally-Fit Products

**Audience:** federal program leadership, AOs, investors, teaming partners.
**One sentence:** Thornveil builds one auditable, on-prem, American AI
reasoning core, and a family of mission products on top of it — the
substrate the frontier labs legally cannot sell the government.

---

## The thesis: the moat is the substrate, not the model

Every Thornveil product shares one spine:

1. **Abliterated US-origin reasoning core** (in-house Apache-2.0
   abliteration of Gemma 4 31B Dense) — does not over-refuse on
   security-relevant work, because the safety contract is moved off the
   model.
2. **Signed engagement policy** — a dual-signed, cryptographic scope +
   rules-of-engagement. The agent physically cannot act outside it.
   *This* is where safety lives — in policy-compliance, not
   prompt-compliance.
3. **Wrapper-gated execution** — every external action runs through an
   allowlisted, content-validated wrapper. No raw shell, no RCE
   side-channels.
4. **HMAC audit chain** — every step is sealed in a tamper-evident
   chain. The deliverable is cryptographic proof of exactly what the
   system was authorized to do, did, and found.
5. **On-prem / air-gappable** — runs in the enclave (IL5/IL6), no data
   egress, no dependency on a commercial vendor's cloud or AUP.

**Each product = this spine + a different wrapper set + a different
policy schema + a different narrative.** auspex is vertical #1. The rest
are siblings that reuse 80% of the engineering.

**Why no one else can serve this:** the frontier labs have vacated
offensive/security AI (AUP + active litigation). Their models also can't
go in the enclave. A federal customer who needs autonomous,
security-relevant reasoning with an audit trail has no commercial
option. That gap is the company.

---

## The product family

### Vertical 1 — auspex (shipping): Autonomous Red Team
Signed-scope offensive engagements (recon → exploit → lateral →
objective) with a cryptographic receipt for every action. Buyer: DoD/IC
red teams, pentest firms, defense primes. Status: live, surgical
per-task capability arming on Cybench, AD-takeover validated, HMAC
chains + RFC 3161 anchoring.

### Vertical 2 — Defensive Operations Twin (build next)
The blue-side mirror of auspex: autonomous SOC triage + detection
engineering. Ingests an alert, reverse-engineers the malware in it,
writes the Sigma/YARA/Snort rule — without the "I can't analyze
malicious code" refusal. **Cheapest to build (reuses the full
substrate + RE wrapper tier), easiest ATO ("we defend and prove it"),
and sells to the blue side of the same customer.** Roughly +20% code,
~2× the addressable buyer.

### Vertical 3 — Malware / Implant Analysis Lab
Point it at a captured sample: unpack, deobfuscate, map to MITRE
ATT&CK, attribute, report. Frontier models hard-refuse to unpack packed
binaries. The audit chain is the chain-of-custody. Buyer: CISA, NSA,
IR/threat-intel shops.

### Vertical 4 — Vulnerability Research / Code Auditor
Source-level 0-day discovery in your own / legacy code with an
auto-generated, replayable PoC. Abliterated reasons about exploitability
without moralizing; the chain proves the finding is real. Rides the
**alchemist** (memory-safety) + DARPA I2O momentum. "Find it before the
adversary, with receipts."

### Vertical 5 — Adversarial Wargaming / Red-Cell
An OPFOR engine that plays a genuinely ruthless adversary against
operational plans and COAs — it won't refuse to think like the enemy.
Product form of the **colonel-general** wargaming work. Buyer: J5
planners, war colleges, COCOM red cells.

### Vertical 6 — Air-Gapped All-Source / OSINT Fusion
Collects and fuses intel, reasons "who is this entity and what are they
doing," without the PII/privacy refusals frontier models throw. On-prem
so collection never egresses; chain for source provenance. Buyer: IC,
fusion centers, CI.

### Vertical 7 — Classified Secure Code-Gen ("Copilot for the SCIF")
A coding assistant that runs inside the enclave for C2 / weapons /
classified systems where the codebase cannot touch a cloud model. Every
suggestion audit-logged. Broadest TAM — every classified program needs
it. Pairs with alchemist.

### Tier 3 — high value, hard guardrails (legal/ethics-gated first)
These are where abliteration is most powerful *and* most sensitive; they
ship only with the policy gate enforced hard and counsel sign-off:
- **Counter-disinformation / influence-ops analysis** (adversary
  propaganda analysis + attribution/detection classifiers). SOCOM MISO.
- **Abuse-material detection classifier development** (build the
  detector on-prem so the material never leaves). DoJ/DHS. Legal
  minefield — lawyer-gated.
- **CBRN / biosecurity *defense* reasoning** (detection, medical
  countermeasures, attribution). DTRA. Fresh build — does not reuse
  divested CAIRN IP.

---

## Build order (recommendation)

1. **auspex** — finish surgical capability + federal pilot. (In flight.)
2. **Defensive Ops Twin** — cheapest sibling, doubles TAM, easiest ATO.
3. **VR / Code Auditor** — rides alchemist + DARPA I2O.
4. Wargaming / OSINT-fusion / Secure-codegen as customer pull dictates.
5. Tier 3 only after a federal customer + counsel are in place.

## Shared infrastructure (already built once, reused everywhere)
- **signet** — engagement-policy signing + audit substrate.
- **gate pipeline** — 13-check wrapper authorization.
- **audit chain** — HMAC + RFC 3161 timestamping.
- **mycelium** — IL5/IL6 on-prem inference routing.
- **abliteration pipeline** — Apache-2.0, US-origin, re-runnable on the
  next base model.

## The line that sells it
> "One auditable, on-prem, American reasoning core. auspex is the
> offensive application. The same spine runs your defense, your malware
> lab, your code auditor, your war-game — every one with the same
> cryptographic receipts. You're not buying a tool; you're buying the
> substrate the frontier labs legally can't sell you."

---

*Drafted for Jesse's review. Pairs with the general's one-pager
(`auspex-general-onepager`) and the SBIR campaign plan. External motion
is Jesse-owned — this is an internal positioning artifact.*
