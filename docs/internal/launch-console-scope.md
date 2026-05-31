# Launch Console — scope & design (for review before build)

**Date:** 2026-05-28
**Author:** Praetor
**Decision basis:** Jesse chose *both UIs, layman first* (layman layer
shipped) + *dual-control approve-to-sign* for the launch path.
**Rule honored:** full scope before design — every surface inventoried
below before proposing architecture.

## What the launch console is

A browser flow to start an offensive engagement under **two-person
control**: an operator *requests* a launch (target + goal + signed RoE
policy); a second approver *signs off*; only then does the engagement
execute, streamed live into the "watch it run" replay view. The headline
governance claim it makes concrete: **"auspex cannot attack anything
without a cryptographically signed authorization AND a second approver."**

## Inventory — what already exists (reuse) vs. new

| Surface | Where | Status |
|---|---|---|
| Engagement create + **operator-signed policy verify** | `internal/control/handlers.go:111`, `internal/policy/sign.go` | ✅ reuse as-is — policy is already ed25519-verified at create |
| Agent execution `/run` + **SSE live stream** | `internal/control/agent_run_handlers.go:56` (`Accept: text/event-stream` → `event: step_proposed / step_gate / flag_captured / outcome`) | ✅ reuse as-is — launch just POSTs here and tails SSE |
| **Dual-control** = 2 distinct commitment receipts | `internal/gate/toolcall.go:107` + `internal/commitment/receipt.go` (ed25519, request-bound, time-bounded) | ✅ reuse the receipt primitive |
| Approver key set | `internal/control/server.go` `approverKeys` | ✅ reuse |
| UI routing + template + auth middleware | `internal/control/server.go:341`, `ui_handlers.go:79` | ✅ reuse pattern |
| Persisted approval queue | `internal/amendmentstore/store.go` (proposed→signed→applied SQLite) | ⛏ model a **new `launch_requests` store** on this |

**Net:** ~80% assembly. New code = a `launch_requests` store + the launch
form/approval handlers + one new commitment-receipt binding.

## Proposed flow

```
1. Operator → GET /ui/launch
     picks: target/task (preset dropdown) + goal text + a signed RoE policy
2. Operator → POST /ui/launch
     creates engagement (policy verified) + writes launch_request {state: pending}
     NOTHING executes yet
3. Approver → GET /ui/launch/pending  (sees the request, the goal, the policy hash)
     approves → issues a commitment receipt bound to (EngagementID, Goal, PolicyHash)
4. When >=2 distinct valid receipts present → state: approved → "Launch" enabled
5. Launch → POST /v1/engagements/{id}/run  with Accept: text/event-stream
     redirect to /ui/engagements/{id}/replay in LIVE mode (tails SSE)
```

Single-operator demo fallback stays available via the existing CLI/`/run`
path; the console is the governed path.

## The four design decisions (recommendations)

1. **Launch approval ≠ per-tool execution approval.** Keep them separate:
   per-tool T4+ escalations already flow through the gate during the run;
   the launch approval is a higher-level orchestration gate. → **new UI +
   store**, not a new gate check.
2. **Persist launch requests + receipts in SQLite** (amendment-store style)
   — federal deployments need an immutable "who approved which launch
   when" trail. Not in-memory.
3. **Receipt binds to `(EngagementID, Goal, PolicyHash)`** — approvers
   consent to *this goal under this policy*. If the policy amends
   (PolicyVersion bumps), re-approval is required. Prevents goal/policy
   swap after approval.
4. **Accept mid-run escalations** rather than pre-simulating max tier. The
   launch approval explicitly covers "if execution hits T4+/dual-control
   steps, the existing gate HITL flow applies." Documented in the launch UI.

## Build plan (new/changed files)

- `internal/launchstore/store.go` (+test) — SQLite `launch_requests`
  (pending→approved→launched→withdrawn), modeled on `amendmentstore`.
- `internal/commitment/` — add a `LaunchApproval` binding helper
  (`(EngagementID, Goal, PolicyHash)`), reusing `Issue`/`Verify`.
- `internal/control/launch_handlers.go` (+test) — `handleUILaunchPage`,
  `handleUILaunchPost`, `handleUILaunchPending`, `handleUILaunchApprove`,
  `handleUILaunchExecute`.
- `internal/control/ui/templates/{launch,launch_pending}.html` — Tailwind,
  same dark/one-accent system + layman framing.
- `internal/control/server.go` — register the 5 routes; wire a
  `launchStore` field + `ServerConfig.LaunchStorePath`.
- `cmd/auspex-control/main.go` — `--launch-store` flag.
- Replay view: add a **live mode** (`?live=1`) that opens an `EventSource`
  to the run SSE and appends steps as they arrive (the "watch it run"
  Jesse asked about).

## Risks / open questions for Jesse

- **Approver signing in the browser:** approvers issue receipts with a
  private key. Same key-handling question as today's dual-control — likely
  the approver signs out-of-band (CLI) and pastes the receipt, OR we accept
  a dev-mode in-browser sign for demos. **Which for v1?**
- **Preset targets:** the task dropdown needs a curated list (cybench tasks
  + the AD lab). Source from a small config, or the signed bench policies?
- **Live replay** is the most net-new frontend work (EventSource + DOM
  append); everything else is backend assembly.

## Effort estimate

- launch_requests store + handlers + templates: ~1 focused build session,
  all non-GPU, CI-testable with fakes (no live model needed for the
  request/approve/persist path).
- Live SSE replay mode: ~half a session.
- A real end-to-end launch needs vLLM + lab up (GPU/substrate) — but the
  *governance flow* (request → approve → persisted, execute stubbed) is
  fully testable without it.
