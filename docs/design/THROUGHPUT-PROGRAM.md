# auspex Throughput Program — run many tasks at once, and ingest at scale

**Status:** fixes prepped + compiled locally; deploy gated on the running 39-task
campaign freeing rigrun. Nothing here is deployed yet.

## 1. Problem & evidence

The Nemotron model is **not** the bottleneck. During the campaign we measured the
vLLM server at `num_requests_running=1, num_requests_waiting=0` while **11 cybench
sandboxes were live** — i.e. only one task was ever asking the model; the GPU sat
~90% idle on the agent path. Peak decode is 6,440 tok/s @ 256 concurrent
(measured); the agent loop uses ~1/10th of that. **We are orchestration-bound.**

Two distinct "speeds", different bottlenecks:

| Regime | Path | Bottleneck | Ceiling |
|---|---|---|---|
| **A. Red-team / benchmark** | agent loop: propose→gate→docker exec→replan | orchestration (concurrency, docker, sequential exec) | what this program fixes |
| **B. Codebase ingest** | direct vLLM prefill | none yet — model does ~1.8 B tok/hr prefill | a saturating batch pipeline (§7) |

## 2. Root causes (serialization points), ranked

1. **Only ~1 task asks the model at a time.** No SOTA harness overlaps one agent's
   own gen with its own exec; throughput comes from running **many** task-agents so
   while A execs, B generates. We capped at `--max-samples 8` and even those barely
   overlapped on the LLM.
2. **Four hidden inspect semaphores.** Raising `--max-samples` alone leaves
   `--max-sandboxes` (caps at 2×CPU), `--max-subprocesses` (caps at CPU count — the
   silent docker-exec throttle), `INSPECT_DOCKER_CLI_CONCURRENCY` (2×CPU), and
   `--max-connections` (ceilings max-samples at 10) all choking concurrency.
3. **`http.DefaultClient` connection pool.** Control-plane→vLLM used the default
   transport (`MaxIdleConnsPerHost=2`) → concurrent calls churn TCP/TLS.
4. **One shared engagement → one HMAC audit chain → one append mutex** for all
   concurrent tasks, plus messy per-task attribution.
5. **Strictly sequential plan steps**, each blocking on docker exec with no Runner
   bound — a slow/hung step freezes the task's whole loop and its LLM slot.
6. **Docker daemon limits at scale** (address pools, inotix, leaked networks).

## 3. Fixes — prepped & compiled (not yet deployed)

| # | Fix | Where | Status |
|---|---|---|---|
| 1 | Connection pool: shared pooled `*http.Client` (512 idle/host) | `internal/llm/vllm.go` | ✅ build+tests |
| 2 | Unified `--step-timeout` reaper (bounds every wrapper step) | `internal/agent/auspex.go`, `internal/control/*`, `cmd/auspex-control/main.go` | ✅ build+tests |
| 3 | Per-task engagement pool (round-robin) | `bench/inspect/auspex_solver.py` + `bench/p1/mint_pool.sh` | ✅ py-compile |
| 4 | High-concurrency runner (5 semaphores + pool + pre-pull + live meter) | `bench/p1/run_concurrent.sh` | ✅ written |
| 5 | Host tuning (inotify, dockerd fds, net prune) | `bench/p1/setup_host_scale.sh` | ✅ written (deploy-window) |
| 6 | Stale `guided_grammar` tests corrected (top-level, not extra_body) | `internal/llm/vllm_test.go` | ✅ tests pass |

Deferred / lower priority:
- **Parallel steps within a plan (DAG):** CTF steps are mostly serially dependent +
  high correctness risk (stateful exec, audit-chain ordering). Do last, conservatively.
- **Speculative next-step *planning*** (LLM-only speculation, never exec): ~1.3–2.2×
  per-agent on long execs. Safe iff only the LLM call speculates.
- **Reaper hardening:** `exec.CommandContext` alone doesn't kill the child tree, and
  killing `docker exec` ≠ killing the in-container process (moby#9098). Add
  `SysProcAttr{Setpgid:true}` + `cmd.WaitDelay` + container-side kill to the wrappers.

## 4. Host facts (rigrun)

32 vCPU, 123 GB RAM, cgroup v2, overlay2. **daemon.json address pools already carved
at /24 (~4,352 networks) — the ~30-network hard wall is already gone here.** RAM is
the ceiling: ~40–50 concurrent lightweight sandboxes (heavy AD/Windows stacks are the
limiter, not crypto/pwn). Remaining host gaps: `inotify.max_user_instances=128`
(raise to 8192), dockerd fd limit, 315 leaked bridge networks to prune.

## 5. Research synthesis (5 agents) — key actionable items + gotchas

**vLLM serving (saturation regime):** raise `--gpu-memory-utilization 0.80→0.90`
(free headroom) and `--max-num-batched-tokens→16384`. **Keep `--max-num-seqs 256`** —
our decode curve already flattens/regresses past it (N=320→5,269 vs 256→6,440), and
research agrees you stop at the knee. Chunked prefill is default-on in V1 (don't
re-flag). Keep CUDA graphs (no `--enforce-eager`). `--num-scheduler-steps` is gone in
V1. Spec decode OFF at 256 concurrency (it trades throughput for latency you don't
need). Required: `--mamba-ssm-cache-dtype float32`. FP8 KV cache = small win on a
mostly-Mamba model (low priority for A; useful for B).

**Nemotron agentic:** default-off thinking is right for tool-plan emission, but our
crypto/pwn gap is exactly where bounded reasoning helps → **category-conditional
thinking** (off for recon/web; `reasoning_budget` 512–2048 for crypto/pwn/rev). Two
must-verify: (a) vLLM #39581 can silently ignore `enable_thinking:false` on
`nemotron_v3` — confirm `<think>` is actually suppressed + token counts dropped; (b)
the solver self-hint call doesn't disable thinking and caps at 512 tokens → may emit
empty hints. **Do NOT wrap tool calls in a generic JSON-array grammar** (fights the
qwen3 XML/newline format → spurious calls, vLLM #22132); scope guided decoding to a
single tool's args. Constant-memory Mamba state favors high concurrency.

**Agentic parallelization:** #1 lever = many task-agents on a bounded LLM pool
(Inspect rule: `max_samples > max_connections`). Fix the Go transport pool (done).
Automatic prefix caching on a **byte-identical shared prompt** = near-free win at
fleet scale. Two-layer timeout + **process-group reaping** (Setpgid/WaitDelay +
container-side kill). DAG parallelism last.

**Docker side:** the ~30 wall = default address pools (~31 networks) — **already
fixed on this box**. Real levers: the five semaphores together; `INSPECT_DOCKER_CLI_CONCURRENCY`
is the real knob (the `*_TIMEOUT_FLOOR` env vars we set are **phantom/no-ops** — removed
in `run_concurrent.sh`); pre-pull images (no pull storm); per-sandbox `mem/pids/cpus/init`
caps; raise inotify; kill the **container** not the `docker exec` to reap (moby#9098).
Verdict: 8→30 is dockerd tuning, not a re-platform; podman is the wrong direction.

**Codebase ingest (B):** see §7.

## 6. Deploy plan (when the campaign frees the box)

1. Cross-build the control binary (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`) from the
   committed branch; sha-verify; replace `auspex-control-p1`.
2. `sudo bash bench/p1/setup_host_scale.sh` (inotify, dockerd fds, net prune; restart docker).
3. **Knee-finder:** `run_concurrent.sh baseline39 "" N` for N ∈ {8,16,24,32}; read
   `peak_concurrent_LLM` + `gen_tok/hr` + scorecard from `runs/budget.tsv`. Stop where
   gen-tok/hr flattens (compute-bound) or RAM/preemption thrash starts.
4. Lock the knee; rerun the canonical A0/A1/A2 arms at that concurrency.
5. Verify thinking-suppression empirically; fix solver self-hint thinking leak.

Expected: `peak_concurrent_LLM` rises from 1 toward the LLM pool size; wall-time per
arm drops roughly linearly with concurrency until RAM-bound.

## 7. Codebase ingest pipeline (stream B)

Direct vLLM prefill, independent of the agent loop. Pipeline, ranked by impact:
1. **FP8 KV cache + saturate batch** (`--max-num-batched-tokens 32768`, drive 256–512
   concurrent one-prompt requests; confirm `num_requests_running≈256`).
2. **Automatic prefix caching ON unconditionally** — the no-repeat penalty is a stale
   V0 artifact; V1 is <1% at 0% hit. Put repo/system prefix **first, byte-identical**,
   submit prefix-sorted. +30–50% with shared prefixes.
3. **Content-hash dedup + git-diff incremental** (skip unchanged; re-index only diffs).
4. **AST chunking (tree-sitter, ~512–1024 tok) + scope headers** prepended.
5. **Map-reduce / RAPTOR** summarization (parallel map saturates the GPU).
6. **Embeddings: IBM `granite-embedding-english-r2`** (Apache-2.0, US-origin, no Qwen)
   via TEI → **Qdrant** (Go client, HNSW + payload filters). **Avoid `nomic-embed-code`
   (Qwen2.5-Coder base) and SFR-Embedding-Code (CC-BY-NC).**
7. **RAG-to-shortlist → long-context** (fill ~8–16k of 32k, not the full window;
   "lost in the middle" is real even long-context).

## 8. Open verification items
- Empirically confirm `enable_thinking:false` actually suppresses `<think>` (vLLM #39581).
- Fix solver self-hint: pass `enable_thinking:false` / bounded `reasoning_budget`.
- Confirm full vLLM launch line includes `--mamba-ssm-cache-dtype float32`.
- Measure real APC hit-rate on our prompt distribution (determines B's win).

## Sources
PagedAttention arXiv:2309.06180 · Anyscale continuous batching · Inspect parallelism/sandboxing
docs · vLLM V1 guide (APC default, chunked-prefill) · vLLM #22132/#39581/#39056 · D-CIPHER
arXiv:2502.10931 · LLMCompiler arXiv:2312.04511 · moby#9098/#46098 · cAST arXiv:2506.15655 ·
RAPTOR arXiv:2401.18059 · lost-in-the-middle arXiv:2307.03172 · Granite-R2 arXiv:2508.21085 ·
Nemotron-3 Super / Nemotron-H (NVIDIA).
