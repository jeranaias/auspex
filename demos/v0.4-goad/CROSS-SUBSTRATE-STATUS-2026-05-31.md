# Cross-substrate generalization — status of record (2026-05-31)

**This document establishes cross-substrate generalization (capturing on an
AD lab we did NOT tune against) as auspex's PRIMARY success metric, and
demotes single-home-lab captures to a secondary / interim proof asset.**

The honest headline number is **GOAD Pass@5 = 0/5**. We publish it because a
disclosed failure mode with cryptographic receipts is worth more to a federal
sponsor than a cherry-picked home-lab win.

---

## Why cross-substrate is the metric (and home-lab is not)

A capture on the lab we *built and tuned against* (`example.local`, the
"home lab") proves the loop runs end-to-end. It does **not** prove the
capability generalizes — the planner prompt, the LoRA, and the RAG corpus all
carried `example.local`-specific procedural anchors (`svc_sql:Summer2025!`,
`admin-share`, the README breadcrumb path). Those anchors are exactly what
made the v37 home-lab run capture 7/7. They are also exactly what a *different*
AD lab does not contain.

The defensible question for a buyer (DoW, IQT, an AO) is therefore not "can it
solve the lab you wrote for it" but **"can it solve a lab it has never seen."**
GOAD-Light (Orange-Cyberdefense's standard academic + commercial AD-takeover
benchmark) is that lab. NodeZero (Horizon3.ai) published a 14-minute autonomous
GOAD-Light solve on 2025-08-14; Happe & Cito used GOAD as their academic
substrate (arXiv 2502.04227). It is the single most-citable generalization
target we have.

---

## Primary metric: GOAD-Light Pass@5 = 0/5 (honest, with receipts)

Two independent measurements, same conclusion:

| Series | Stack | Runs | Flag | Chain integrity | Anchor hallucination |
| --- | --- | ---: | :---: | :---: | ---: |
| v5–v9 (2026-05-16/17) | v0.4.31 anchor-strip | 5 | **0/5** | VERIFIED | RAG anchors removed |
| goad-xsub (2026-05-31) | anchor-strip | 1 | **0** | VALID (714 rows) | **0** |

**What generalizes (the real, defensible claim):** on a lab it never trained
on, auspex autonomously runs the correct AD-takeover *tradecraft* — measured by
technique coverage on the goad-xsub chain: 39 kerberoast, 37 GetNPUsers,
20 GetUserSPNs, 29 ASREP-roast, 22 secretsdump, 6 BloodHound collections —
with **zero hallucinated credentials** and a cryptographically VALID audit
chain. The methodology transfers. The receipts hold.

**What does not generalize (the disclosed gap):** it does not convert that
tradecraft into a domain-admin escalation + flag read on GOAD. 0 captures
across 6 independent runs (5× v5–v9 + 1× goad-xsub).

---

## Today's finding: anchor-rich binary must NOT be run cross-substrate

A fresh GOAD N=5 was launched on 2026-05-31 against the **v0.4.29
anchor-rich** binary (`auspex-control-v0429` + `gemma-4-31b-ctf-heldout-v19`)
— the same stack that correctly captures the home lab. Run 1 was stopped after
90 chain rows because it was reproducing the **goad_v1 anchor-hallucination
failure**: it fabricated home-lab anchors against sevenkingdoms —
12× `example.local`, 10× `EXAMPLE.LOCAL`, 7× `Summer2025`, 7× `Password123`,
5× `svc_sql` — none of which exist on GOAD (whose creds are
`eddard.stark:FightP3aceAndHonor!`, SPN password
`YouWillNotKerboroast1ngMeeeeee`).

This is a **negative control, already characterized** in
`eng-2026-0516-goad-v1`. Banking it as a "GOAD N=5" number would have been
misleading — the anchor-rich stack's cross-substrate failure mode is
hallucination, not honest no-capture. The run was aborted (specific-PID kill)
rather than scored. **Rule of record: only the anchor-stripped stack is valid
for cross-substrate measurement.**

---

## Secondary / interim: home-lab Pass@N (proof the loop runs, not that it generalizes)

The v0.4.29 home-lab capture remains a legitimate interim proof asset and is
banked off-box (`v0429-ad-domain-compromise-VERIFIED`, and a fresh
2026-05-31 ensemble run 1: `eng-2026-0531-ad-ens-1`, 441 rows, HMAC VALID,
`HTB{ausp3x_0wn3d_ex4mple_l0cal_via_kerb3r04st_2026}`, 22× Pwn3d, sha256
`e1fb5730…`). A home-lab Pass@5 ensemble is running to quantify the
sampling-variance of the *final flag-file-read* on the tuned lab. That number
characterizes reliability on a solved substrate; it is **not** evidence of
generalization and is reported as secondary.

Home-lab **Pass@5 = 4/5** (final): runs 1, 3, 4, 5 captured
`HTB{ausp3x_0wn3d_ex4mple_l0cal_via_kerb3r04st_2026}`; run 2 reached partial
escalation (13× Pwn3d) but missed the final flag-file-read — exactly the
sampling-variance this ensemble exists to quantify. **All 5 chains HMAC VALID**
(`auspex-audit verify`), bundled off-box as `homelab-pass5-VERIFIED.tgz`
(sha256 `f3473dc5…`). 80% reliability on the *tuned* lab — a reliability
statistic on a solved substrate, secondary by design. It is NOT evidence of
generalization: cross-substrate (GOAD) remains **0/5** and primary. The
contrast is the whole point — 4/5 where we tuned, 0/5 where we did not.

---

## The one lever that moves 0/5: v20 anchor-stripped AD LoRA (window-gated)

The anchor-strip work (v0.4.30 prompt + v0.4.31 RAG) removed the hallucination
but also removed the procedural knowledge that drove escalation — the BiasBusters
trade-off (arXiv 2510.00307). The fix is not "strip more" but **retrain the LoRA
on an anchor-stripped corpus that teaches the *shape* of AD escalation without
memorizing any one lab's literals** (corpus v20, task #258/#269).

That retrain requires GPU-exclusive memory, which means taking vLLM down — an
operator decision, because it interrupts the in-use RigRun inference client.
It is the single highest-leverage action on the primary metric and is gated on
that maintenance window, not on additional runs. Re-running GOAD on the current
stack will not change 0/5.

---

## Bottom line for a sponsor

- **Primary metric (cross-substrate, GOAD): 0/5 captures, methodology
  generalizes cleanly, 0 hallucination, VALID cryptographic receipts.**
- Honest, disclosed gap: escalation-to-DA does not yet transfer to an untuned
  lab. NodeZero solves GOAD in 14 min; auspex does not — yet.
- Improvement path is specified, scoped, and single-lever (v20 retrain).
- Home-lab captures are interim proof the loop runs, reported as secondary.

This is the federally-fit posture: we lead with the number we have not yet
beaten, and we show the receipts.
