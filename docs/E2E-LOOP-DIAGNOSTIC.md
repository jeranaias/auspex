# End-to-end loop diagnostic (PR 7.0)

## What this document is

A read of the agent loop as it stands on `main` at `dc96f54` to
identify the *exact* code-level gaps blocking end-to-end
autonomous pentesting. This is the v0.3 sprint kickoff doc.
Each gap below names a file:line and a fix scoped to a single
PR.

## The four gaps

### Gap 1: Audit chain does not emit `tool_invocation` entries

**Where:** `internal/agent/auspex.go::Runner.appendAudit`
(lines 306-336).

**What it does today:** Writes `audit.Entry{Kind:
audit.KindCheckResult, ...}` for both `phase="evaluate"` and
`phase="executed"`. The Detail map carries `tool`, `target`,
`reason`, but **does not** carry `bundle_hash`, `invocation_id`,
or `evidence_class`.

**What's wrong:** The replay-manifest builder shipped in PR
6.10 (`internal/replay/manifest.go::Build`) walks the chain
looking for `audit.KindToolInvocation` entries with
`detail.bundle_hash` populated. With the current Runner, **the
chain has zero `tool_invocation` entries**, so a replay
manifest built from a real engagement chain has empty
`ToolInvocations` and zero proof of what tools ran.

The PR 6.8 evidence-class taxonomy has the same shape problem:
findings carry an EvidenceClass field but findings never reach
the audit chain at all (gap 2).

**Fix (PR 7.2):**
* Add a `KindToolInvocation` audit append after successful
  `executeStep` with detail = `{tool, invocation_id,
  bundle_hash, args (canonical JSON), evidence_class}`.
* Compute the bundle hash from the wrapper output (the
  encrypted bundle on disk has a deterministic content hash; if
  not, hash the canonical-JSON of `wrapper.Output.Findings`).
* Keep the existing `check_result` entries -- the v0.3
  manifest builder needs both: check_result for gate decisions,
  tool_invocation for the executed-tool record.

### Gap 2: Findings never reach the audit chain

**Where:** `internal/agent/auspex.go::Runner.executeStep` (lines
279-304). The wrapper returns
`wrapper.Output{Findings: []Finding}`, but the Runner only
records `len(out.Findings)` as a count on `ExecutedStep`. The
findings themselves never become audit entries.

**What's wrong:** The replay manifest's `FindingRef` array is
built from `audit.KindFindingRegistered` entries that don't
exist. PR 6.8 (evidence-class) ties evidence_class to the
finding -- but the audit chain doesn't know about findings at
all.

The downstream consequence is severe: the report (Mercury) and
the manifest are built from two different sources of truth.
The report reads findings directly from wrapper outputs; the
manifest reads from the audit chain. They will diverge.

**Fix (PR 7.2, same PR as gap 1):**
* For each `wrapper.Finding` in `out.Findings`, append an
  `audit.KindFindingRegistered` entry with `detail = {kind,
  asset, severity, title, evidence_class, invocation_id}`.
* This lets the manifest builder verify finding linkage AND
  lets Mercury read findings from the chain (single source of
  truth).

### Gap 3: Re-plan ignores findings (no wrapper-to-wrapper handoff)

**Where:**
* `internal/agent/types.go` -- `ProposeInput` and
  `CritiqueInput` carry no findings. `Plan` has no findings
  field.
* `internal/agent/strategist.go::Critique` (line 111) -- only
  forwards refused-step + prior-critiques. No findings.
* `internal/agent/auspex.go::Runner.Run` (lines 113-249) -- the
  re-plan branch (line 229) fires only when a step is refused.
  When a step *succeeds*, the loop moves to the next step in
  the **same** plan; it never re-plans on findings.

**What's wrong:** This is the demo-killer. The whole point of
an autonomous loop is "httpx finds nginx 1.18 -> next step is
nuclei nginx-1.18 templates." Today, Strategist emits a single
plan up front, the loop executes it, and the loop ends. There
is no findings-driven re-planning.

**Fix (PR 7.3):**
* Add `Findings []wrapper.Finding` to `ProposeInput` and to
  `CritiqueInput`.
* Extend `Plan` with an optional `RePlanTriggers` field
  describing which finding shapes should trigger a re-plan
  (e.g., `tech_detection -> nuclei nginx-1.18`).
* In `Runner.Run`, after each successful step, if any of the
  emitted findings match a re-plan trigger OR the engagement
  policy declares "always re-plan on new findings", call
  `Strategist.Critique` (or a new `Strategist.RePlan`) with
  the accumulated findings and merge the resulting plan into
  the remainder.
* Cap re-plan depth; the existing `MaxReplans` covers refusal-
  driven re-plans; add a separate `MaxFindingDrivenReplans`
  ceiling so a runaway nuclei chain doesn't loop forever.

This is the deepest fix in the sprint. PR 7.3 is a full PR by
itself.

### Gap 4: Default Strategist tool list is stale

**Where:** `internal/agent/strategist.go::defaultStrategistTools`
(lines 52-61). Lists 8 tools (synthetic_recon, tcp_portscan,
nmap, httpx, masscan, subfinder, gowitness, nuclei). Missing:
**ffuf, sliver**.

**What's wrong:** Strategist won't propose `ffuf` or `sliver`
because the system prompt enumerates the allowed tools and
those two are absent. The wrappers exist; the planner just
can't see them.

**Fix (PR 7.0, this PR):**

Trivial -- add the two missing tool names. Done in this PR.

---

## Beyond the four code gaps

### Real-target lab (PR 7.1)

Today's wrapper smoke tests run against `127.0.0.1` synthetic
listeners or HTTP servers spawned in-process. The agent loop
has never been exercised against:

* A real, intentionally-vulnerable target on a real network
  interface
* A real rigrun-served LLM (every test mocks `llm.Client`)
* A real audit chain at scale (we have stress tests for chain
  throughput; we don't have a "run a 30-minute engagement
  against a vulnerable lab" test)

**PR 7.1 builds the lab:**
* `demos/lab/docker-compose.yml` with intentionally-vulnerable
  nginx (mod-security disabled, exposed config endpoints) on
  ports 8080 + 8443
* Pinned image hashes; bring-up under 30 seconds
* Tear-down idempotent
* `demos/lab/README.md` documents what's in there and what
  CVEs nuclei templates should detect

### Sliver lifecycle test (PR 7.4)

The sliver wrapper exists. The `internal/cleanup/verify_sliver.go`
no-callback verifier exists. The end-to-end "stage implant ->
verify callback registers in C2 -> drain to cleanup" cycle has
never been exercised against a real Sliver server.

**PR 7.4 stands up a Sliver C2 in the lab and exercises:**
* Implant generation via the wrapper
* Callback to the C2 (proves the implant runs)
* Cleanup-drain triggered by closing the engagement
* Verifier confirms no callback after drain

### Integration test as v0.3 acceptance (PR 7.5)

**PR 7.5** is the headline test:

```go
func TestE2E_FullEngagement_AgainstSyntheticLab(t *testing.T) {
    // Brings up the lab, opens an engagement, runs Strategist
    // against a real LLM, executes through the gate, hits real
    // findings via httpx -> nuclei chain, generates a Mercury
    // report, builds a replay manifest, verifies the manifest
    // round-trips against the real audit chain. All artifacts
    // checked into demos/v0.3/.
}
```

When this test passes, v0.3 ships.

---

## Sprint sequencing

```
PR 7.0 (this PR): diagnostic doc + tool list fix
PR 7.1: synthetic vulnerable lab
PR 7.2: audit chain emits tool_invocation + finding_registered
PR 7.3: findings-driven re-plan path
PR 7.4: sliver lifecycle against live C2
PR 7.5: end-to-end integration test + recorded demo
```

Estimated total: 5-7 days of focused work depending on what
breaks once we run against a real LLM.
