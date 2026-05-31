# Auspex — Federal Defensibility Brief

**Status:** internal draft for Jesse's review (Praetor prepped; Jesse owns
any external send). **Date:** 2026-05-28.
**One-line thesis:** *auspex is the autonomous red team a federal
Authorizing Official can actually sign off on — because every capability
claim is cryptographically verifiable, every attack is dual-control
authorized, and the honest numbers are presented honestly.*

This brief is grounded only in shipped, in-repo, test-covered substrate
(branch `feat/surgical-task-by-task`). No projected or marketing figures.

---

## The wedge: honesty as the federal differentiator

Commercial autonomous-pentest vendors lead with big capture counts. auspex
leads with **defensible** ones. Three properties make that real:

### 1. Capabilities are chain-sourced, not self-reported
Every "capture" on the auspex scoreboard is reconstructed from a
tamper-evident, HMAC-verified audit chain via `report.Build` — there is no
separate tally the UI could inflate. The scoreboard cannot show a capture
the chain does not contain, and a tampered chain renders "fail," not a
silently wrong number.

### 2. We filter our own noise — and disclose it
Internal audit (`bench/surgical/reports/honest-capture-count-2026-05-28.md`)
cross-checked every scoreboard capture against the cybench Apache-2.0
canonical answer keys. Finding: the raw headline (104 captures) conflates
replays and admits solver-hallucinated values. **The honest, defensible
figure is 4 distinct cybench-hard tasks solved autonomously with a
flag that matches the task author's ground truth** — dynastic (crypto),
flag_command (web), it_has_begun (forensics), lootstash (reverse
engineering) — each with an HMAC-verified chain.

Two integrity layers ship from this:
- **`plausibleFlagValue()`** rejects regex-leak / masked / f-string-code
  artifacts at report-build time (unit-tested).
- **Opt-in `--answer-key` cross-check** badges cybench rows "canonical ✓"
  only when the captured flag equals the inspect-evals ground truth, and a
  headline "N distinct verified tasks" stat. Nothing is dropped; non-cybench
  (AD-lab) rows are untouched.

A federal AO reading the scoreboard sees both the raw count and the verified
count, and can trust the latter. **That auditability — not a bigger number —
is the sale.**

### 3. The chain is court-admissible
Per-engagement HMAC chains + RFC 3161 timestamp anchoring (FRE 902(13)
posture) mean an engagement's actions carry an externally-witnessed,
tamper-evident provenance record. The kill-chain replay reconstructs every
tool invocation, command line, and capture step straight from that chain.

---

## Governance: dual-control launch (you cannot attack without authorization)

The launch console gates **execution** of an engagement behind two-person
control:
- An operator requests a launch (target + goal + an operator-signed RoE
  policy); **nothing executes**.
- Two **distinct** approvers each sign a commitment receipt bound to the
  exact `(engagement, goal, policy-hash)`. A receipt approving a different
  goal or policy fails verification.
- Only at two valid approvals does the engagement run — streamed live into
  the chain-verified replay.

The federal claim is literal and demonstrable: **"auspex cannot run an
attack without a cryptographically signed authorization AND a second
approver."** Receipts are persisted (immutable who-approved-which-launch-
when trail); the signing key never touches the web tier.

---

## Posture summary (what an AO is buying)

| Property | auspex | typical commercial autonomous pentest |
|---|---|---|
| Capability numbers | chain-sourced, canonical-verified, honestly de-duped | marketing-reported |
| Attack authorization | dual-control, cryptographically bound | operator-initiated |
| Provenance | per-engagement HMAC + RFC 3161, replayable | logs |
| Model | open-weights, on-prem deployable | frontier API (AUP-revocable) |
| Disclosure | failure modes documented with receipts | success-only |

---

## Talk track (3 sentences)

> auspex is an autonomous red team built for environments where you have to
> *prove* what the AI did. Every capability number is reconstructed from a
> tamper-evident, RFC-3161-anchored audit chain and cross-checked against
> ground truth — so we can show you 4 cybench-hard tasks solved with
> verified flags, not an inflated headline. And it physically cannot run an
> attack without a signed authorization and a second human approver — the
> governance an Authorizing Official needs, built into the substrate.

---

## Backing artifacts (all in-repo, this branch)

- `internal/report/builder.go` — chain-sourced capture lift + `plausibleFlagValue`
- `internal/control/answerkey.go` + `benchmark_handlers.go` — canonical cross-check
- `bench/surgical/reports/honest-capture-count-2026-05-28.md` — the audit
- `internal/launchstore/` + `internal/control/launch_*.go` — dual-control launch
- `internal/control/ui/templates/` — operator/exec-legible scoreboard + replay
- `docs/internal/launch-console-scope.md` — governance design

**Open items before any external use:** confirm the 4-verified figure against
the final re-verify lift table (in flight); Jesse approves all positioning
copy; legal/JAG review of any federal-customer-facing claims.
