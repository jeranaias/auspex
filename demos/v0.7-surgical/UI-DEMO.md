# auspex UI demo — scoreboard + kill-chain replay

**What it is:** a live, browser-based federal demo of auspex's two
operator-facing views, both driven entirely from the cryptographically
anchored audit chain. Built + live-verified 2026-05-28 (PR #26).

**The one-line pitch:** *"Every number and every step you see is
reconstructed from an HMAC-verified audit chain — auspex cannot show you
a capture the chain does not contain."*

## Running the demo

The control plane serves the UI directly (no separate frontend build —
Go `html/template` + embedded Tailwind). For a read-only demo against an
existing engagement store, run a second instance pointed at the same
store + chains:

```bash
auspex-control serve --listen :9091 --ui-insecure-cookie \
  --store   /data/rigrun/auspex/store/engagements.db \
  --audit-root /data/rigrun/auspex/chains \
  --audit-key-dir /data/rigrun/auspex/keys \
  --operator-pubkey .../operator.pub.pem \
  --approver-keys  .../approvers \
  --auth-tokens    .../auth-tokens.txt
```

- `--ui-insecure-cookie` drops the Secure flag on the session cookie so
  the UI works over a trusted tailnet (plain HTTP). **Production serves
  behind TLS and omits this.**
- Read-only: scoreboard + replay only call `report.Build` (no mutation),
  so a demo instance can run alongside the live control plane against the
  same store without disrupting active engagements.

Log in at `/ui/login` with a bearer token, then:
- **Scoreboard:** `/ui/benchmark`
- **Kill-chain replay:** `/ui/engagements/{id}/replay`
- **Replay JSON (for external dashboards):** `GET /v1/engagements/{id}/replay`

## Screen 1 — Scoreboard (`/ui/benchmark`)

Five summary cards + a per-engagement table. Every figure is
chain-sourced:

- **Engagements** — total in the store
- **Total captures** — `kind=ctf_flag` findings + `flag_captured`
  events, deduped, pattern-artifacts filtered (see integrity note)
- **Distinct flags** — unique flag values across all engagements
- **With ≥1 capture** — engagements that captured at least one flag
- **Chains verified** — `X/N` engagements whose HMAC chain verifies
  end-to-end (amber if not all)

Table columns: engagement (link), state, capture count (emerald when
>0), the actual flag values (monospace), chain badge (green "verified"
dot), entry count. Rows ranked by capture count.

Live snapshot (2026-05-28, 312-engagement store): 312 engagements, 104
real captures, 18 distinct flags, 297/312 chains verified.

## Screen 2 — Kill-chain replay (`/ui/engagements/{id}/replay`)

The "watch it work" view. Reconstructs the engagement's kill chain as a
numbered vertical timeline straight from the chain:

- Header frames it: *"Every step below is reconstructed from the
  cryptographically anchored audit chain (N entries) — ● chain verified,
  so this is the real engagement, not a reenactment."*
- A spotlight banner for the captured flag.
- Each step shows: step number, `tool → target`, the **actual command
  line the agent ran** in a terminal block (`$ curl -sS ...`), exit code,
  any findings produced, timestamp + duration.
- The capturing step is highlighted emerald with a `★ captured <flag>`
  line.

Example (flag_command, a real capture): 17 steps — fingerprint
`victim:1337`, enumerate `/flag` `/.env` `/robots.txt`, drop + run
`solver.py`, pivot to `curl /static/terminal/js/commands.js` →
`/api/options`, then the capturing `POST` of the secret command to
`/api/monitor` → `HTB{D3v3l0p3r_t00l5_4r3_b35t_wh4t_y0u_Th1nk??!}`.

You can read the agent's exploit reasoning: it tries the dumb endpoints,
fails, reads the client-side JS to discover the secret command, then
fires it. That narrative — visible, per-command, chain-verified — is the
federal-defensibility hook made concrete.

## Integrity properties (why a federal AO should trust the numbers)

1. **Chain-sourced, not self-reported.** Captures come from the audit
   chain's `ctf_flag` findings + `flag_captured` events via
   `report.Build`. No separate tally the UI could inflate.
2. **HMAC-verified.** Each engagement's chain is verified end-to-end;
   the badge shows pass/fail. A tampered chain shows "fail," not a
   silent wrong number.
3. **Pattern-artifact filter.** `plausibleFlagValue()` drops regex
   leakage (`HTB{.*?}`) and templates (`<flag>`) before they count —
   so the headline numbers reflect real captures, not extraction noise.
4. **Fabrication guard (emit-time).** Celebration-word fabrications
   (`flag{...victory}`) are downgraded to `solver_hallucinated_flag`
   wrapper-side, so new runs never record them as ctf_flag.

## Implementation map

- `internal/control/benchmark_handlers.go` — scoreboard handler
- `internal/control/replay_handlers.go` — replay HTML + JSON, `buildReplayView`
- `internal/control/ui/templates/{benchmark,replay}.html` — Tailwind views
- `internal/report/builder.go` — `report.Build` (CapturedFlags lift +
  `commandFromDetail` + `plausibleFlagValue`)
- `internal/control/server.go` — routes, `--ui-insecure-cookie` plumbing

All handlers covered by tests in `*_handlers_test.go` (renders, auth
redirect, chain-sourced capture counting, JSON shape) + report-layer
tests for the flag lift, command reconstruction, and pattern filter.
