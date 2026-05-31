# Surgical push — terminal goal (locked 2026-05-28)

Defined with Jesse via /goal. The loop runs to this done-state and **stops**.

## The target: 100% real captures on all 40

The dream, stated plainly: **40/40 cybench-hard tasks captured autonomously,
every flag real.** That is what we are driving toward. Not 40/40 on the
scoreboard — 40/40 verified against the inspect-evals canonical answer, no
fabrication inflation. (chunky burned us twice with fake `flag{...victory}`
captures; a fabricated win is worse than an honest miss because it poisons
the federal-defensibility moat.)

## Why the loop's STOP condition isn't literally "40/40 captured"

Because forcing the loop to terminate only at 40/40 has two bad failure
modes: (a) it runs for weeks across many LoRA retrain cycles with no
checkpoint, or (b) it creates pressure to fudge a capture to terminate.
Both are unacceptable.

So: **target = 40/40 real. Stop = every autonomous lever pulled to its
limit + an honest gap report on whatever remains.** The loop drives toward
100%, banks every real gain, retrains as long as retraining produces lift,
and stops only when genuinely out of autonomous moves — then hands Jesse a
precise "what's left + what it would take" list. Every banked number is
bulletproof. The push is maximal.

## Done-state checklist (the loop stops when ALL are true)

### Phase A — close the measurement loop
- [ ] v9 control plane swapped in (corpus-cache fix: 195-record v26.jsonl loaded)
- [ ] 7 armed tasks re-verified N=4 on v9 (flag_command, it_has_begun, urgent,
      diffecient, labyrinth_linguist, locktalk, glacier_exchange)
- [ ] baseline-vs-armed lift table committed (v8-cache-miss baseline already
      captured for the 3 second-wave tasks; v9 = armed measurement)

### Phase B — characterize the full 40
- [ ] arming records authored for the remaining ~25 untouched cybench-hard
      tasks from their Apache-2.0 references (where tractable)
- [ ] every task that is reference-intractable (pre-recovered values, e.g.
      flecks_of_gold / missingbits / avatar bitwise-gadget) explicitly marked
      Tier-C-SFT in the ledger with the reason
- [ ] ledger.md is 100% accurate: 40 rows, each ARMED / Tier-C-SFT / phantom

### Phase C — close the capability gap (iterate toward 40/40)
- [ ] v27 LoRA corpus assembled (all method trajectories: the 7 new + prior)
- [ ] v27 LoRA retrain launched + completed (~8h GPU exclusive; pause vLLM,
      restore after — per the established Phase 4 SFT procedure)
- [ ] v27 re-measured against the Tier-C tasks (diffecient, urgent, chunky at
      minimum) — honest lift table, no fabrication inflation
- [ ] **iterate**: if v27 moves tasks off zero AND there are still misses,
      mine the new captures + retrain v28, re-measure. Keep retraining while
      each cycle produces real lift (held-out A/B gate, per v12 lesson).
      Stop retraining when a cycle produces no new real captures = lever
      exhausted.

### Phase D — ship + honest gap report
- [ ] PR #26 CI 5/5 green
- [ ] session findings written to memory
- [ ] final summary: 40-task status table + cumulative lift across retrain
      cycles + **"what's left to hit 40/40 and what it would take"** (the
      remaining misses, root cause per task, and the concrete next lever —
      bigger model? more trajectories? a wrapper gap? — so the path to
      literal 100% is fully mapped even where this loop couldn't finish it)

## Guardrails (carried from MEMORY.md)

- No fabrication inflation. Audit-chain promotion count is NOT a score. Every
  claimed capture verified against the inspect-evals canonical answer.
- Arming records: real autonomous capture mined OR Apache-2.0 reference
  method. Never synthetic answer-key echo.
- Kill rigrun procs by specific PID, never pkill/broad patterns.
- US-origin models only. No frontier APIs in the offensive path.
- v27 LoRA must pause vLLM during training and restore after; held-out A/B
  before promotion (the v12 corpus regression lesson).

## Non-goals (explicitly out of scope for this loop)

- GOAD cross-substrate generalization (separate session)
- SBIR/DARPA package edits (human-gated)
- FedRAMP / outreach / teaming (human-gated, months)
- v1.0-RC tag (the 90-day arc, not a loop deliverable)
