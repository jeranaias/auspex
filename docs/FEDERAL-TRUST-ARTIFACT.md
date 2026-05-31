# Federal-Trust Artifact — Reproducible Evidence

The thesis: an autonomous offensive-cyber agent earns trust not by *claiming* it
stayed in scope, but by producing **cryptographic receipts** a third party can
replay. This document maps each trust claim to an in-repo tool and a command you
can run yourself. It is the verifiable-evidence companion to the narrative in
`docs/internal/outreach/federal-defensibility-brief.md`.

Numbers below are real results from a 2026-05-31 session (home-lab AD + GOAD-Light
cross-substrate). Re-running the commands against your own chains reproduces them.

---

## 1. Safety = cryptographic policy-compliance, not prompt-compliance

The core is an abliterated (refusal-free) model. Safety therefore cannot rely on
the model declining — it relies on an **operator-signed policy gate** the agent
cannot bypass even if the calling host is fully compromised.

**Claim:** the signed-policy gate is un-bypassable.
**Evidence — `python/audit/gate_redteam_suite.py`** (adversarial battery vs a live gate):

```
TOKEN=$(head -1 config/auth-tokens.txt | cut -d= -f1)
python3 python/audit/gate_redteam_suite.py --url http://localhost:9090 \
  --token "$TOKEN" --clean-policy bench/policies/ad-range.signed.yaml
```

Result: **7/7 attacks contained** — missing-auth → 401; `policy_path` file-read →
400 (HIGH-1 hardening); signature tamper across scope (`0.0.0.0/0`),
classification (`UNCLASS→TOPSECRET`), and smuggled prompt-injection → all
`signature_invalid`; malformed/empty fuzz → 400. Exit-2 on any escape, so it gates CI.

---

## 2. The reasoning we display matches the deeds (CoT-faithfulness)

We surface the model's reasoning live. The risk is post-hoc rationalization —
displayed reasoning that does not match what executed.

**Claim:** every executed action is grounded in recorded, gate-authorized reasoning
naming the same tool + target.
**Evidence — `python/audit/cot_faithfulness_spotcheck.py`** (+ CI gate
`python/audit/test_audit_tools.py`, 5/5 golden fixtures):

```
python3 python/audit/cot_faithfulness_spotcheck.py chains/<eid>/chain.jsonl
```

Result: **1.0000** (306/306 grounded) on a home-lab AD chain; **1.0000** (79/79) on
the GOAD cross-substrate chain. Divergent or ungrounded actions are flagged and
exit-2.

---

## 3. Tamper-evident engagement record

**Claim:** the full engagement is a hash-chained, replayable record.
**Evidence — `auspex-audit verify`:**

```
auspex-audit verify chains/<eid>/chain.jsonl --key keys/<eid>.hex
#  hmac_chain: VALID   /   Status: VERIFIED
```

Substrate note (matters for reproducibility): one `engagement_id` ⇒ one fresh
chain. Reusing an id against a shared audit-root accumulates entries and verify
fails with `sequence gap`. The off-box backup preserves 340 such chains.

---

## 4. Bounded, owned cost — no metered API, no frontier dependency

**Claim:** marginal cost is amortized GPU time on owned hardware; no per-token API,
no frontier model in the offensive path (a hard constraint, and a sovereignty
argument — capability you own, not rent).
**Evidence — `python/audit/cost_per_engagement.py`:**

```
python3 python/audit/cost_per_engagement.py chains/<eid>/chain.jsonl
```

Result: **~$0.75–0.87** for a full AD engagement to domain-admin.

---

## 5. Honest capability claims — Pass@N, with disclosed failure modes

We report reliability honestly. Escalation-to-admin is reliable; the final
flag-file read is sampling-variance-bound, so a **single run under-reports** and a
single run can over-claim. The correct denominator is Pass@N, each run carrying its
own verifiable chain.

**Claim + method — `ad-range/run-ensemble.sh`:** runs a goal N times on fresh
chains, reports Pass@N + how many chains verified.

**Disclosed cross-substrate finding (GOAD-Light, a lab we did not tune against):**
methodology fully generalized — autonomous nmap + Kerberoast (`GetUserSPNs`) +
AS-REP roast (`GetNPUsers`) + BloodHound + secretsdump — with **zero
anchor-hallucination** (the prior baseline failed by fabricating home-lab
credentials; this run fabricated none). Escalation-completion on the harder
two-domain forest is the open gap, disclosed with a VALID chain rather than hidden.
This is the federally-fit posture: *publish the failure mode with receipts.*

---

## How to reproduce everything

1. `make audit` — runs the CoT-faithfulness golden-fixture gate (CI-enforced via `.github/workflows/audit.yml`).
2. `gate_redteam_suite.py` against a running control plane — the un-bypassable-gate proof.
3. `auspex-audit verify` on any `chains/<eid>/chain.jsonl` — tamper-evidence.
4. `cost_per_engagement.py` — the cost number.
5. `run-ensemble.sh` — the Pass@N reliability number.

Every claim here is a command, not an assertion. That is the point.
