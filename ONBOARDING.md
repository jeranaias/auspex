# auspex onboarding

For an incoming co-founder or engineer. The repo is private; you
will need a GitHub account on the org and the corresponding SSH key
on the box you'll work from.

The doc is structured as **1-day / 1-week / 1-month** so you have a
concrete sense of what "ramped" means at each milestone.

---

## Day 1: get the demo running

Goal by EOD: you've cloned the repo, built every binary, and run
`scripts/demo.sh` end-to-end with the verified-audit-chain banner
on stdout.

### Setup

```bash
git clone git@github.com:jeranaias/auspex.git
cd auspex
go version           # 1.22+
go build ./...       # all 9 binaries compile
go test ./...        # 16 packages green
```

### Run the demo

```bash
AUSPEX_DEMO_NO_WAIT=1 bash scripts/demo.sh
```

Expected output (last few lines):

```
[==> Verifying audit chain]
Audit chain verification:
  rows:       N
  hmac_chain: VALID
Status: VERIFIED
```

If the demo doesn't pass, **stop**, dig in, fix it. A broken
demo is the #1 signal something is structurally wrong on your
machine. Look at `build/demo/state/server.log` first.

### Read the four foundational docs

In order:

1. [`docs/00-VISION-AND-WEDGE.md`](docs/00-VISION-AND-WEDGE.md) -- what we
   are; why we win.
2. [`docs/01-ARCHITECTURE.md`](docs/01-ARCHITECTURE.md) -- the four-stage
   signet pipeline (admission / inspection / commitment / record);
   the eight specialist agents (Strategist / Auspex / Hephaestus /
   Mercury / Hekate / Charon / Scribe / Sentinel).
3. [`docs/02-SCOPE-AS-CODE.md`](docs/02-SCOPE-AS-CODE.md) -- engagement.yaml
   shape; the five amendment shapes (Expansion / Contraction /
   Reclassification / ROE / Authority).
4. [`docs/04-SIGNET-INTEGRATION.md`](docs/04-SIGNET-INTEGRATION.md) -- gate
   checks, audit chain (per-engagement layout), receipt chain,
   verification model.

By EOD: you can explain in one sentence what "behind the gate"
means and why it's the wedge.

---

## Week 1: walk the codebase

Goal by EOW: you've read every package's doc-comment, run every
test in -v, and you can find any feature in <30 seconds.

### The packages

```
internal/
  policy/         engagement.yaml -> signet.yaml compile + verify;
                  amendment types + apply pipeline
  gate/           runtime check pipeline; 13 standard checks;
                  gate.Open loads + verifies signed policy
  audit/          HMAC-chained JSONL; Registry interface
                  (DiskRegistry per-engagement, SharedRegistry
                  legacy); RFC 3161-style anchor abstraction
  evidence/       per-engagement encryption keys (DiskKeyRegistry)
                  + AES-256-GCM cipher
  cleanup/        per-engagement artifact ledger; verifier
                  registry (e.g., implant_no_callback for Sliver)
  amendmentstore/ proposed/signed/applied amendment persistence
  engagement/     SQLite state machine: draft -> authorized ->
                  active <-> paused / amendment_pending /
                  contraction_pending -> cleanup -> closed
  wrapper/        9 wrappers (synthetic_recon, tcp_portscan, nmap,
                  httpx, masscan, subfinder, gowitness, nuclei,
                  sliver) + WriteEvidence pipeline
  llm/            rigrun HTTP client + StubClient; what every
                  agent calls
  agent/          Strategist (planner) + Loop (per-step gate +
                  exec) + Runner (orchestrator + audit + HITL +
                  SSE events) + Mercury (reporter)
  report/         Markdown + HTML rendering; Build assembles
                  Report from store + audit chain + evidence;
                  Narrative type for Mercury output
  control/        HTTP REST + server-rendered web UI; the
                  long-running daemon

cmd/
  auspex-policyc      compile, sign, verify, amend, lint
  auspex-audit        verify, head, tail, gen-key, anchor,
                      migrate-shared-to-per-engagement
  auspex-engagement   create + state transitions
  auspex-gate         CLI gate.Evaluate
  auspex-commit       commitment receipt CLI
  auspex-control      the HTTP server (REST + UI)
  auspex-run          gated wrapper invocation CLI
  auspex-report       generate Markdown / HTML reports
  auspex-agent        end-to-end Strategist + Runner + Mercury
                      driver against an engagement
```

### Read the recent history

```bash
git log --oneline 768f610..HEAD
```

The Phase 1 PR push (commits since `768f610`) is well-annotated;
each commit body explains the **why**. Read at least the top
half of bodies for every commit.

### Run tests with -v

Pick three packages a day; `go test -v ./internal/<pkg>/...`
and read the test names. The tests document the contracts.

### By EOW

- You can name every gate check (13) and explain when each fires.
- You can sketch the agent loop on a napkin.
- You can find any feature in `git grep` in <30 seconds.

---

## Month 1: ship a real change

Goal by EOM: you've shipped a non-trivial PR that lands on
`main`, and you've seen at least one full engagement run via
`auspex-agent run` (with rigrun stub if needed).

### Suggested first PRs (low-risk, high-learning)

* **Add a passive recon wrapper** -- e.g., DNS history via
  SecurityTrails or Censys. Follow the subfinder pattern.
  Touches: `internal/wrapper/`, `cmd/*/main.go`, smoke harness.
* **Add a gate check** -- e.g., a "max engagement budget"
  check that refuses tool invocations after the engagement has
  consumed N hours of operator time. Touches: `internal/gate/`,
  `internal/policy/`, golden file regen.
* **A new policy.Lint warning** -- e.g., warn when an
  engagement has authorized but no test_categories enabled.

### Federal-fit bar

For anything that touches gate, audit, or evidence:

* Will an AO read this and accept it? If you're not sure, write
  the AO-facing one-paragraph justification first. If the
  justification doesn't write itself, the design isn't done.
* Reproducibility: same engagement + same data + same code +
  same model = same output. Determinism is a federal
  requirement, not an aesthetic preference.
* Tamper-evidence: every consequential decision lands in the
  audit chain. If your code path can do anything an
  investigator might want to second-guess later, it must
  audit-write.

### Engagement walk-through

By EOM, run a full engagement end-to-end against the demo
fixtures:

```bash
# 1. Compile + sign a policy
auspex-policyc compile internal/policy/testdata/valid/acme-external.yaml \
  --output /tmp/eng.signet.yaml
auspex-policyc sign /tmp/eng.signet.yaml --priv ~/.auspex/op.priv.pem

# 2. Start the control plane
auspex-control serve \
  --audit-root /tmp/auspex/chains \
  --audit-key-dir /tmp/auspex/keys \
  --evidence-key-dir /tmp/auspex/evidence-keys \
  --rigrun-stub-file /tmp/stub-responses.json \
  --operator-pubkey ~/.auspex/op.pub.pem \
  --auth-tokens /tmp/tokens.txt \
  --listen :8080 &

# 3. Drive the agent loop
auspex-agent run \
  --engagement eng-2026-0517-acme \
  --goal "Discover public-facing services on the in-scope domain" \
  --policy /tmp/eng.signet.yaml \
  --operator-pubkey ~/.auspex/op.pub.pem \
  --audit-root /tmp/auspex/chains \
  --audit-key-dir /tmp/auspex/keys \
  --rigrun-stub-file /tmp/stub-responses.json \
  --output /tmp/report.md
```

Watch the events stream on stdout. Read the final
`/tmp/report.md`. Audit-verify the engagement's chain:

```bash
auspex-audit verify /tmp/auspex/chains/eng-2026-0517-acme/chain.jsonl \
  --key /tmp/auspex/keys/eng-2026-0517-acme.hex
```

If you've done this once and understood every step, you're ramped.

---

## When you get stuck

* `docs/SESSION-STATUS-2026-05-09.md` -- the resume note from
  Weeks 1-4 of the Phase 1 push.
* `docs/PHASE-1-EXECUTION.md` -- the strategic plan; what we did
  and what comes next.
* `docs/13-RISK-REGISTER.md` -- the known risks; if your
  question is "why don't we just X," check here first.
* The commit log -- the most authoritative thing in the repo.
  Every PR's commit body is a postmortem of the decision
  trade-offs at that moment.
