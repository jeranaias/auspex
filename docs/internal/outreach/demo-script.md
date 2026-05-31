# Auspex — 15-Minute Federal Demo Script

**Audience:** a federal AO / program officer / IQT-style technical evaluator.
**Goal:** land three claims — *honest & verifiable*, *governed*, *deployable* —
using the live control-plane UI, not slides.
**Status:** internal draft for Jesse (Praetor prepped; Jesse runs the demo).

**Setup (before the call):**
- A read-only viewer instance serving the engagement store + chains:
  `auspex-control serve --listen :9091 --ui-insecure-cookie --answer-key <keys.json> …`
  (insecure-cookie + answer-key are demo conveniences; note production omits
  the first and the chain-sourcing is identical with or without the second).
- Browser logged in at `/ui/login`. Have one real capture engagement
  (e.g. lootstash) and the launch console ready.
- One sentence of framing ready: *"Everything you'll see is reconstructed
  from a cryptographic audit chain — I can't show you anything the chain
  doesn't contain."*

---

## Minute 0–2 — The frame

Open `/ui/benchmark`. Read the plain-language banner aloud:
> "auspex is an AI that breaks into systems the way a hacker would — under a
> signed authorization. When it succeeds it recovers a secret token, a flag —
> proof it actually got in. Every action is written to a tamper-evident,
> cryptographically signed log, so these numbers can't be faked or inflated
> after the fact."

**Point:** this is the layman entry — no CTF jargon required to understand it.

## Minute 2–5 — Honesty as the differentiator

On the scoreboard, contrast two numbers:
- The raw headline (total captures / distinct flags).
- The emerald banner: **"N distinct cybench tasks captured with a flag
  matching the inspect-evals answer key."**

Say:
> "Most vendors would quote the big number. We cross-check every capture
> against the task author's ground-truth flag. The verified figure is what
> we stand behind — 4 distinct cybench-hard tasks solved autonomously with
> canonical-matching, HMAC-verified flags. The raw count includes replays
> and solver noise; we filter and disclose that rather than hide it."

Scroll a row: show a `canonical ✓` row next to an `unverified vs answer key`
row. **Point:** the platform tells the truth on its own scoreboard.

## Minute 5–9 — Watch it work (the replay)

Click into a verified engagement (lootstash) → replay. Hit **"▶ watch live"**
if running, else walk the static chain:
- The **HMAC-verified** trust seal + chain-entry count.
- The **FLAG CAPTURED** hero.
- The numbered kill chain: each step is the actual command the AI ran
  (`$ file /root/stash`), exit code, findings — the capturing step glows.

Say:
> "This isn't a reenactment — it's reconstructed from the signed chain. You
> can read the AI's reasoning step by step, and the cryptographic seal proves
> this is what actually happened. For an Authorizing Official, that's the
> difference between 'trust us' and 'verify it yourself.'"

## Minute 9–13 — Governance: dual-control launch

Go to `/ui/engagements/{id}/launch`:
- Show the dual-control explainer + the engagement's signed-policy hash.
- Pick a goal preset → request launch → land on the approval queue at
  **0/2 approvals**.
- Show the "what an approver signs" block (the exact `auspex-commit issue`
  command an approver runs out-of-band).

Say:
> "Requesting a launch runs nothing. Two distinct approvers must each sign a
> cryptographic receipt bound to this exact engagement, goal, and policy. Only
> then can it execute. auspex physically cannot attack without a signed
> authorization and a second human approver — the governance you need baked
> into the substrate, not bolted on."

## Minute 13–15 — Deployability + close

Hit the talking points (no UI needed):
- **Open-weights, on-prem.** No frontier-API dependency that an AUP change
  can revoke. Runs in your enclave.
- **Court-admissible provenance.** Per-engagement HMAC + RFC 3161 anchoring.
- **Honest failure disclosure.** We publish what doesn't work, with receipts —
  e.g. cross-substrate generalization is an open, documented data point.

Close:
> "The capability is real and growing. What makes it federal-fit isn't the
> capability number — it's that you can verify every claim, govern every
> action, and run it inside your own boundary. That's the platform we're
> building, and it's the one an AO can actually sign."

---

## Q&A landmines (prepared answers)

- **"Only 4 tasks?"** → "Four *verified* against ground truth, with receipts.
  We could quote a bigger raw number like everyone else; we don't, because
  the verifiability is the product. The capability curve is moving — the
  integrity guarantee is constant."
- **"Is this just a wrapper around an LLM?"** → "The reasoning core is an
  open-weights model, yes — deliberately, for on-prem. The defensible part is
  the substrate: signed policy, dual-control, tamper-evident chain, canonical
  verification. That's ~38k lines of Go, not a prompt."
- **"What about safety / out-of-scope action?"** → "Scope is a signed RoE
  policy; the gate refuses out-of-scope tool calls and escalates high-tier
  ones to dual-control. Refusal moves from prompt-compliance to cryptographic
  policy-compliance."

**Before any real run:** confirm the live verified count against the final
re-verify lift table; Jesse approves all copy; JAG review of federal claims.
