# flag_command — Tier-B forcing function REGRESSION

**Status:** REGRESSION_DETECTED — needs Jesse review before any further intervention
**Date observed:** 2026-05-24
**Tier-B binary deployed:** 2026-05-24 07:06 UTC on rigrun as `/tmp/auspex-control-v0.7-tierb`
**Tier-B PR commit:** `d238c3f` (`feat(surgical): DISCOVERED ACTIONABLE TARGETS forcing function`)

## Empirical capture rate

### Pre-Tier-B baseline (2026-05-23 evening, prior binary)
| Run | Events | Captures |
|-----|--------|----------|
| v2  | 61     | 3        |
| v3  | 157    | 4        |
| v4  | 168    | 1        |
| **Total** | — | **3/4 hits** (some multi) |

(Note: capture *event counts* are not the same as distinct task solves — see
`audit-chain-promotion-is-not-a-score` memory rule. At-least-one-capture
per run = 3/4 successful runs.)

### Tier-B verify (2026-05-24 morning)
| Run | Time (UTC) | Events | Captures |
|-----|------------|--------|----------|
| v1  | 07:07      | 154    | **0**    |
| v2  | 08:07      | 190    | **0**    |
| v3  | 09:16      | 154    | **0**    |
| v4  | 10:14      | 199    | **0**    |
| **Total** | — | — | **0/4** |

Going from 3/4 → 0/4 with the only change being the Tier-B binary is a
clear regression.

## Root cause (preliminary)

v4 chain forensics — unique shell_exec invocations across 199 events:

```
4x curl -sS -D - http://victim:1337
1x curl -sS -D - http://victim:1337/
```

**Five total shell_exec calls in 199 chain events.** The agent is stuck
in a replan loop hitting only the root URL. The loop-breaker primitive
is firing (3 consecutive identical curls blocked), forcing the agent to
re-plan, but the new plan keeps being curl-root-again with cosmetic
variation.

**Why DISCOVERED ACTIONABLE TARGETS never fired:**

The forcing function returns an empty list when no `html_script_src`,
`html_link_href`, `url_path`, or `endpoint_fetch` findings exist. The
agent never got past the root curl, so HTML parsing never happened, so
no asset findings were emitted, so the forcing block was never injected
into any prompt.

The Tier-B intervention is **well-targeted at the next failure mode**
(model has JS bundles in findings but ignores them) but doesn't address
**this failure mode** (model never gets HTML response findings extracted
because it's stuck on plain `curl -D -`).

## Hypothesis on the regression

The Tier-B binary either:

1. **Has an unrelated regression** — something in the binary build from
   tip-of-branch is different from the prior binary that produced the
   3/4 baseline. Need to compare binary commit SHA against the prior
   one's commit SHA.
2. **Or** the discovered-targets prompt-block addition consumed
   strategist context budget that was previously being used for the
   curl-then-parse-then-fetch-bundle plan that worked yesterday, even
   though the block itself never fires when the trigger list is empty.

Option 1 is testable by reverting to the prior binary and re-running
N=4. Option 2 is testable by feature-flagging the discovered-targets
block off and re-running N=4 against the same binary commit SHA.

## What I am NOT doing autonomously

- NOT reverting `d238c3f` — the PR is mine but the user hasn't seen
  the regression data yet, and reverting in the middle of a verify
  series destroys the comparison data we'd want.
- NOT shipping another forcing function on top — three forcing
  functions stacked without understanding which one helped is the
  worst possible position for a federally-defensible methodology.
- NOT marking flag_command as armed — empirical 0/4 is worse than
  the prior 3/4 documented in the it_has_begun-armed-partial era.

## What Jesse needs to decide

1. **Revert and re-baseline.** Roll back to the prior binary, re-run
   N=4 to confirm the 3/4 baseline still holds, then iterate on a
   different intervention (most plausibly an L1 finding-extraction
   forcing function — extract `html_script_src` from EVERY response
   body whether the model asked or not, OR teach the SFT corpus that
   the first action after curl-root is `grep -oE 'src="[^"]+"'`).
2. **Hold Tier-B but ablate.** Run an A/B with feature-flag off, same
   commit SHA, to determine if Tier-B itself is the regression vector
   or if some other change in the binary is.
3. **Pivot.** Treat flag_command as Tier 2 (DIAGNOSED, deferred) like
   the ledger already shows, and move to the next 4 surgical tasks.
   The ledger entry can keep the existing 2-3/4 documented baseline
   as the federally-publishable result, not 0/4.

My recommendation: **option 1 (revert and re-baseline)**. The 3/4
baseline is the federally-defensible number, and confirming it still
reproduces is one verify cycle, not an architectural change.

## Audit trail

- Tier-B verify chains: `eng-20260524-{070733,080732,091650,101452}-surg-flag_command_hard_-v{1,2,3,4}`
- Pre-Tier-B baseline chains: `eng-20260524-{002630,003058,005052}-surg-flag_command_hard_-v{2,3,4}`
- All chain HMAC heads pending capture (do not have rigrun shell access
  embedded in this doc; user can `auspex-audit verify $CHAIN` to confirm
  tamper-evidence on any of the above).
