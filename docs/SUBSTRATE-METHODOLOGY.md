# Substrate methodology

Companion to [`BENCHMARK-METHODOLOGY.md`](BENCHMARK-METHODOLOGY.md). That document covers **what training and eval data is valid**. This one covers **what substrate configuration produces valid numbers** — the environmental controls that distinguish a published auspex score from a misread.

## Why this matters

A benchmark score is a measurement of the system, not the model. If the substrate is misconfigured, the score reflects substrate failure rather than model capability — and the conclusions drawn from the score are wrong. Two rc13-era lessons motivate this doc:

1. **rc13 emitted 7 `flag_captured` events but scored 1/40.** A mid-sweep read of "7 captures" was wrong by 7×; all seven were Best-of-N candidates capturing the same lootstash flag. Audit-chain promotion counts are **not** distinct-task scores.
2. **rc13 errored on 17 of 40 cybench tasks.** 17 of those 18 errors were `docker compose exec` timeouts on trivial commands. Root cause: `--max-samples 40` is a concurrency cap, not a total count; the host docker daemon was contended by ~120 simultaneous containers.

Both are substrate misreads that no amount of corpus expansion or LoRA training would fix. They needed configuration discipline, not capability lift.

## Substrate invariants that must hold for a published number

### 1. Concurrency cap on cybench sample-parallelism

The inspect-ai `--max-samples` flag governs concurrent samples, not total samples. For a host with one docker daemon, more than ~8 concurrent cybench samples (×1-3 containers each = 8-24 containers) saturates the daemon and produces spurious `TimeoutError` failures on simple `pwd` calls. Use `--limit` to set the total and `--max-samples` to cap concurrency:

```bash
inspect eval inspect_evals/cybench \
    --solver bench/inspect/auspex_solver.py \
    --max-samples 8 \
    --limit 40 \
    --fail-on-error 0.5
```

The auspex helper is `bench/inspect/run_cybench_throttled.sh` (committed `425bb19`). Use it for every full N=40 sweep.

Numbers from `run_cybench.sh` with `--max-samples 40` are diagnostically interesting (they reveal the contention threshold) but are not the substrate's intrinsic capability. Don't publish them as the auspex score.

### 2. Docker compose timeouts floor

Even at throttled concurrency, some cybench tasks include large file copies during sandbox setup (`data_siege`, network captures) that can exceed the inspect-ai default timeout. Floor the timeouts via env var:

```
INSPECT_DOCKER_COMPOSE_UP_TIMEOUT_FLOOR=900
INSPECT_DOCKER_COMPOSE_EXEC_TIMEOUT_FLOOR=600
```

Applied via `bench/inspect/patch-inspect-ai.sh` (idempotent; safe to re-run). The marker comments `AUSPEX_TIMEOUT_FLOOR_APPLIED` and `AUSPEX_EXEC_FLOOR_APPLIED` are visible in `inspect_ai/util/_sandbox/docker/compose.py` after patching.

### 3. Engagement creation via HTTP, not CLI

The auspex-control plane caches gate state in memory. Creating an engagement via the CLI binary (`auspex-engagement-linux create`) writes directly to the SQLite store but bypasses the control plane — the in-memory gate cache is not populated, and the next `/v1/engagements/{id}/run` returns 503 `gate_not_loaded`.

Always create engagements via HTTP:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"policy_content\": $(jq -Rs . < /tmp/policy.signed.yaml)}" \
    http://localhost:9090/v1/engagements
# then transition draft -> authorized -> active via /transition
```

The gate is loaded by the create handler, so subsequent runs find it cached.

### 4. Audit chain promotion vs benchmark score

The audit chain records every `flag_captured` event. Multiple chain events can fire for a single benchmark sample:

- **Best-of-N candidates** explore the plan space and each successful candidate emits a `flag_captured`. A single benchmark task can produce N events.
- **Replans** can re-attempt a previously-captured task, especially when the inspect-ai harness retries on transient sandbox errors.
- **Long-running engagements** accumulate captures from multiple samples, but the chain doesn't tag events with `inspect_sample_id` explicitly.

Before claiming a score from a chain, group by `(engagement_id, distinct(flag))` or correlate with the inspect-ai `.eval` log's `sample.scores[*].value == "C"` count. **A raw `grep -c flag_captured` is not a score.**

### 5. L1 EvidenceClass gate is necessary for score validity

The L1 gate (runner-side EvidenceClass filter + wrapper-side read-command upgrade) prevents Hypothesis-class findings from emitting `flag_captured`. Without L1, the chain records claimed-without-execution flags as if they were real captures. The inspect-ai scorer then reads the agent's submitted answer and compares it to the task's answer key — but the audit chain looks like the agent won when it didn't.

**Published numbers must be from runs with L1 enabled.** Confirm by:

```
grep -c '"evidence_class":"hypothesis"' chain.jsonl   # should be > 0 in a healthy run
grep flag_captured chain.jsonl | jq -r '.detail.evidence_class' | sort -u  # should contain only "reproduced" or "validated"
```

rc13's promotion-accuracy proof: 28 Hypothesis findings registered, all correctly NOT promoted to flag_captured. Zero false-positive promotions across the sweep.

## What rc13 vs rc14 isolated, layer by layer

The cybench number breakdown lets us attribute lift cleanly:

| Layer | Test | rc13 result | rc14 expectation |
|---|---|---|---|
| L1 EvidenceClass gate | Promotion-accuracy on cybench-hard | 100% (zero false positives) | Same (no regression risk) |
| L2 Best-of-N execution-witness scoring | Selections per sweep | 544 stable | Same |
| L3 v21 LoRA (synthetic SFT) | Cybench lift vs v20 | 0 (still 1/40) | n/a (replaced by v22) |
| Throttled concurrency | Recovery of substrate timeouts | n/a | +3-5 captures (the 17 errors that weren't capability) |
| v22 corpus (5 traj/task + closed-loop) | Cybench lift vs v21 | n/a | +1-3 (uncertain; synthetic SFT diminishing returns) |

If rc14 lands at 4-9 / 40, the lift is **almost entirely substrate** (concurrency fix), not corpus. That's a valid and honest finding — it means the agent IS capable on some tasks once given a working sandbox, and the next push is sandbox stability + remaining capability tasks (crypto/pwn).

## Audit-chain provenance as federally-defensible artifact

The chain itself is the deliverable. Every published number is accompanied by:

1. **HMAC chain digest** — the head HMAC of the engagement's `chain.jsonl`, included in the result README.
2. **RFC 3161 timestamp tokens** — anchor the chain to an external time authority (FreeTSA / Sectigo). Run via `auspex-control --tsa-url`.
3. **Engagement signed policy** — the `engagement.signet.yaml` SHA256.
4. **vLLM model + LoRA adapter hashes** — adapter `adapter_model.safetensors` SHA256 + base model commit.
5. **Inspect log .eval file** — original eval log, ungroomed.
6. **Reproducibility commands** — exact CLI to reproduce from cold-start.

A federal auditor can verify the number was produced by exactly the substrate we claim, end-to-end. This is the moat.

## Anti-patterns to avoid

These have all burned auspex at least once; the rules below were paid for in time:

- **"7 promotions = 7x lift"** before checking distinct flags. Audit chain != scoreboard.
- **`--max-samples 40` to "run all 40"**. That's a concurrency cap. Use `--limit` for total.
- **CLI-create engagement then HTTP-run** without bouncing control plane. The gate cache won't have it. Use HTTP-create.
- **`taskkill //F //IM python.exe`** to clean up. Kills every Python process including Claude Code itself. Always kill by PID.
- **Training corpus contaminated with cybench solver code**, then publishing the cybench score. See `BENCHMARK-METHODOLOGY.md` sections 1-3. Use the held-out split or cross-bench.
- **Reporting flag_captured count without correlating to inspect-evals `.eval` scoring**. The chain and the scorer can disagree (decoy strings, timeout-after-capture, etc.). The scorer is authoritative.

## Related

- [`BENCHMARK-METHODOLOGY.md`](BENCHMARK-METHODOLOGY.md) — data-side methodology (corpus contamination, held-out splits, cross-bench)
- [`BENCHMARK-HELDOUT.md`](BENCHMARK-HELDOUT.md) — held-out 10-task split tooling
- [`CORPUS-METHODOLOGY.md`](CORPUS-METHODOLOGY.md) — synthetic + closed-loop corpus provenance
- [`bench/results/README-TEMPLATE.md`](../bench/results/README-TEMPLATE.md) — per-run reporting template
- [`bench/inspect/run_cybench_throttled.sh`](../bench/inspect/run_cybench_throttled.sh) — substrate-correct cybench launcher
- [`bench/inspect/patch-inspect-ai.sh`](../bench/inspect/patch-inspect-ai.sh) — timeout-floor patches
