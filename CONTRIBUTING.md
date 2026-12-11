# Contributing to auspex

The repo is private; contribution is limited to Thornveil and named
co-founders / engineers. Read [`docs/00-VISION-AND-WEDGE.md`](docs/00-VISION-AND-WEDGE.md)
before contributing — auspex's federal-fit + behind-the-gate design
choices are load-bearing, not aesthetic.

## Operating principles

* **The model is adversarial input.** No agent decision reaches a
  wrapper without a deterministic gate check. If you find yourself
  writing code that lets an LLM bypass a check, stop and fix the
  gate first.
* **Audit everything.** Every gate decision, every state transition,
  every tool invocation, every amendment lands in the per-engagement
  HMAC chain. New code that touches the engagement state machine,
  the gate, or wrappers MUST add audit entries.
* **Scope is law.** New wrappers MUST declare a risk tier, a
  category, and the side-effect classes they produce. New gate
  checks MUST be deterministic given identical inputs.
* **No Claude / Anthropic attribution anywhere in the repo.** All
  commits authored as `Jesse Morgan <jesse@thornveil.ai>` until a
  real co-founder is identified and claims the work. Don't add
  `Co-authored-by:` lines, don't reference AI assistance in commit
  bodies, and don't leave prompt artifacts in code or comments.

## PR shape

* Branch name: `impl/<area>-<artifact>-v0.X` (e.g.,
  `impl/wrapper-burp-v0.2`).
* One PR-scale change per branch.
* Commit body explains the **why**, not the diff. State the
  decision, the alternative, and what it costs to revisit later.
* `go build ./...` clean.
* `go test -timeout 120s -race ./...` green.
* `gofmt -l .` empty.
* `go vet ./...` clean.
* If the change is user-visible, `scripts/demo.sh` still runs
  end-to-end with `AUSPEX_DEMO_NO_WAIT=1` and produces a verified
  audit chain.
* Merge to main with `git merge --ff-only`. Do not create merge
  commits on `main`.

## Adding a new wrapper

A wrapper is a Go type satisfying `wrapper.Wrapper`:

```go
type Wrapper interface {
    Name() string                    // unique within the registry
    Description() string             // short; surfaced in UI
    RiskTier() string                // T0..T7
    Category() string                // recon_passive | recon_active |
                                     // vuln_scan | exploitation |
                                     // post_exploitation | destructive
    BurnClass() string               // low | medium | high
    SideEffectsDeclared() []string   // target-side log signatures

    Validate(Invocation) error
    Execute(ctx, Invocation) (*Output, error)
}
```

Steps:

1. Drop a new file at `internal/wrapper/<name>.go`.
2. If the wrapper invokes an external binary, follow the nmap /
   masscan / nuclei pattern: define an `allowed<Name>Args` map,
   reject anything outside it in `Validate`. Active flag-allowlists
   are non-negotiable — a wrapper that lets the operator pass any
   flag has no defense against a model proposing a flag the gate
   wasn't configured to evaluate.
3. Findings: emit `wrapper.Finding` records with `Kind`, `Asset`,
   `Severity`, `Title`, optional `Description`, and free-form
   `Detail` map. Severity follows the auspex vocabulary:
   `critical` / `high` / `medium` / `low` / `info`.
4. Side effects: declare every category of target-side log entry
   the wrapper produces. The audit chain records this; an operator
   reading post-engagement should be able to reconstruct what the
   target's defenders saw.
5. ProducedArtifacts: if the wrapper creates an artifact requiring
   cleanup (implant binary, persistence registry value, deployed
   credential), emit a `ProducedArtifact` per item with
   `CleanupMethod` and `VerificationPredicate`. The engagement
   state machine refuses close until each is verified.
6. Tests: `internal/wrapper/<name>_test.go`. Use the fake-binary
   pattern (`fake<name>Source` Go source string compiled into a
   stub binary at test time) for end-to-end Execute tests. Don't
   require the real binary on PATH for CI.
7. Register in:
   * `cmd/auspex-control/main.go` (the HTTP server's wrapper
     registry)
   * `cmd/auspex-agent/main.go` (the agent CLI's wrapper registry)
   * `test/wrapper-smoke/smoke_test.go` (the contract harness;
     add the wrapper to the registry list AND bump the count
     assertion)
8. If the wrapper is referenced by `Strategist`'s default tool
   list, update `internal/agent/strategist.go`
   `defaultStrategistTools`.

## Adding a new gate check

A check is a Go type satisfying `gate.Check`:

```go
type Check interface {
    Name() string                  // unique
    Evaluate(req Request) Result   // deterministic
}
```

Steps:

1. New file `internal/gate/<name>_check.go` and
   `<name>_check_test.go`.
2. If the check has configuration, add a typed config in
   `internal/policy/signet_types.go`:
   `type <Name>CheckConfig struct { ... }`. yaml.v3 tags must be
   declared explicitly.
3. If the check derives config from the source engagement.yaml
   doc, add a `compile<Name>` helper in
   `internal/policy/compile.go` and call it from `buildPipeline`.
4. Wire in `internal/gate/gate.go` `buildCheck` switch.
5. Tests: cover the happy path, every `gate.DecisionRefuse`
   reason code, every `gate.DecisionEscalate` reason code, and
   the "config absent / config empty" edge cases. The federal-fit
   bar: a check that sometimes-passes-sometimes-refuses on
   identical input fails review.
6. Regenerate the golden file:
   `./bin/auspex-policyc compile internal/policy/testdata/valid/acme-external.yaml > internal/policy/testdata/golden/acme-external.signet.yaml`.
7. Update README.md's gate-check count.

## Decision log

When you make a non-obvious decision in a PR (e.g., "we picked
AES-GCM over ChaCha20-Poly1305 because AES-NI is universal on
federal hardware"), append a one-line entry to
[`docs/OPEN-DECISIONS.md`](docs/OPEN-DECISIONS.md) under
"Resolved during Phase 1" (or the equivalent section for the
phase you're in). The decision log is the single most useful
artefact for an incoming co-founder.

## Memory hygiene

If a finding is non-obvious or surprising, drop a memory note in
`~/.claude/projects/.../memory/` so future sessions don't
re-derive it. See the `feedback_*.md` and `project_*.md` files
already present for the shape.

## Getting unstuck

* Run the demo: `AUSPEX_DEMO_NO_WAIT=1 bash scripts/demo.sh`. If
  the demo is broken, the change isn't ready.
* Walk the recent commits: `git log --oneline 768f610..HEAD`.
  Phase 1 is `768f610` forward; the commit messages are the
  authoritative narrative for what / when / why.
* Read [`docs/PHASE-1-EXECUTION.md`](docs/PHASE-1-EXECUTION.md)
  for the strategic plan.
* Read [`docs/SESSION-STATUS-2026-05-09.md`](docs/SESSION-STATUS-2026-05-09.md)
  for the resume note from the long autonomous push that landed
  Weeks 1-4.
