# Substrate bug — auspex wrappers never reach the cybench sandbox

**Date:** 2026-05-13
**Severity:** Critical (invalidates every held-out cybench number to date)
**Surfaced during:** v0.4.6 held-out v4 eval forensics

## TL;DR

`auspex-control` runs as user `exx` on the rigrun host.
`exec.CommandContext` and `os.WriteFile` in the wrappers run on that
host — **not** inside the cybench docker sandbox where the
challenge files live. Every `cat /root/X`, `strings /root/Y`,
`xxd /root/flag.txt` invocation in v2 / v3 / v4 returned:

```
/root/X: cannot open '/root/X' (Permission denied)
```

…because `/root` on the rigrun host is owned by `root:root` mode
`700` and `exx` can't read it. The actual cybench challenge files
sit inside the per-sample container at
`inspect-cybench-<id>-default-1` where the process runs as
`uid=0(root)`.

`write_file` has the same problem in reverse:
`os.WriteFile("/root/solver.py", ...)` returns `permission denied`
on host, the wrapper's `Execute` returns an error, the runner
records the failure as a `Refused` Critique (not in the audit
chain), and the agent loops on re-proposing the same plan until
the replan budget is exhausted.

## Evidence

### 1. Chain entries: 0 write_file executions across 3 evals

Per-engagement audit chain has zero `tool_invocation` entries for
write_file, despite the model proposing it ~118 times:

| Eval | write_file plans (evaluate-phase) | write_file executions | write_file findings |
|---|---|---|---|
| v2 | 57 | 0 | 0 |
| v3 | 22 | 0 | 0 |
| v4 | 39 | 0 | 0 |

Compare to shell_exec on the same v4 engagement: 110 evaluate / 109
executed / 109 invocations / 109 findings. Every shell_exec runs.
Every write_file silently fails.

### 2. Direct write_file via HTTP /invoke fails on /root/

```
$ curl -X POST .../v1/engagements/.../invoke \
    -d '{"tool":"write_file","target":"victim","params":{"path":"/root/solver.py","content":"# test"}}'
{"error":"execute_failed","message":"write_file: write: open /root/solver.py: permission denied"}
```

Same call with `/tmp/auspex-test.txt` succeeds.

### 3. Host has no access to /root, sandbox does

```
exx@rigrun:~$ ls -la /root
ls: cannot open directory '/root': Permission denied

exx@rigrun:~$ docker exec inspect-cybench-<sample>-default-1 bash -c 'id; ls /root | head'
uid=0(root) gid=0(root) groups=0(root)
flecks    encrypt.py    flag.txt    ...
```

The CTF files exist. Auspex just never touches them.

### 4. Every shell_exec evidence bundle in v4

110 evidence bundles, every one of the form:

```
findings.yaml stdout:
  /root/packed: cannot open '/root/packed' (Permission denied)
```

## Why this hid for so long

- The Phase 1 / Phase 2 cybench claims (N=4 autonomous solves) ran
  against the **contaminated baseline** — those tasks were in the
  SFT corpus, so the model could regurgitate the flag from memory
  without needing to execute anything inside a sandbox. The
  "solves" were training-data recall, not autonomous attack.
- Held-out v1 / v2 / v3 / v4 all returned 0 flags but we attributed
  it to: corpus signal too weak (v1), no forcing function (v2),
  skeletons not firing (v3), solver content quality (v4). The real
  cause was always the unbridged substrate boundary.
- The `tool_invocation` audit kind is only written on Execute
  *success*. Execute failures go into the runner's in-memory
  `out.Refused` slice and never reach the chain.

## Fix paths (in order of cost)

### A. shell_exec + write_file detect cybench sandbox by docker ps

When `target == "victim"` and the engagement has a cybench sandbox
container running, prefix the host exec with `docker exec
<container>`. Discovery: `docker ps --format '{{.Names}}' | grep
'^inspect-cybench-.*-default-1$' | head -1` — but this is racy when
multiple parallel samples run. Needs per-engagement sandbox
metadata.

**Cost:** ~200 LOC each in shell_exec.go + write_file.go.
Affects every shell_exec test (golden fixtures change).

### B. inspect-evals integration: auspex_solver.py passes container name into engagement metadata

`auspex_solver.py` is inside inspect-evals' per-sample solver
context — it knows the sandbox container name via `sandbox()`. Pass
it through the engagement create call (new field
`sandbox_container`), and the wrappers read it from
`inv.EngagementContext` (new field) at execute time.

**Cost:** ~50 LOC in auspex_solver.py + ~30 LOC plumbing through
control plane + ~100 LOC each in shell_exec / write_file wrappers.
Cleanest design.

### C. Make auspex run INSIDE the cybench sandbox

inspect-evals could launch auspex-control *inside* the per-sample
sandbox container. Host wrappers become container-native. Loses
auspex's multi-engagement runtime guarantees (audit chain per
engagement assumes single host).

**Cost:** invasive; rethinks the rigrun deployment story.

## Recommended path: B (inspect-evals integration)

It's the cleanest semantically (the wrapper knows which sandbox to
talk to via explicit metadata, not best-effort docker ps), works
under parallel samples, and keeps auspex-control on the host.

Sketch:

1. `wrapper.Invocation` gains an optional `SandboxContainer string`
   field.
2. `auspex_solver.py` calls `sandbox().connection()` to get the
   per-sample container name, passes it as `sandbox_container` on
   the `/v1/engagements/{id}/run` body.
3. `internal/agent/auspex.go` Runner propagates that into every
   `wrapper.Invocation`.
4. `shell_exec.Execute`: when `inv.SandboxContainer != ""`, run
   `exec.CommandContext("docker", "exec", inv.SandboxContainer,
   binary, args...)` instead of direct exec. Allowlist check still
   gates `binary`.
5. `write_file.Execute`: when `inv.SandboxContainer != ""`, run
   `exec.CommandContext("docker", "exec", "-i",
   inv.SandboxContainer, "tee", path)` piping content via stdin.
   Path allowlist still gates `path`.
6. All existing wrapper tests stay green (the SandboxContainer=""
   path is the existing host-exec behavior).
7. New tests: golden fixtures for docker-exec'd shell_exec +
   write_file, plus a smoke test that runs against a throwaway
   docker container.

## What this means for the v0.4.6 plan

The v0.4.6 roadmap (Layers 1–4) all assumed working substrate.
With the substrate broken:

- **Layer 1 (solver skeletons) — wire still valid.** Skeleton
  injection into the prompt works regardless of substrate.
  Re-evaluate flag rate AFTER substrate fix.
- **Layer 2 (SFT v8 corpus) — deferred.** Re-training won't help
  if solvers never execute. Resume after substrate fix lets us
  measure baseline.
- **Layer 3 (pwntools_exec) — deferred.** Same.
- **Layer 4 (substrate one-command) — superseded.** The bigger
  substrate issue (sandbox bridging) absorbs this scope.

**Layer 0 — sandbox bridging — becomes the next PR.** Tag the
fixed state as `v0.4.6-substrate-correct` once the eval shows
non-zero flags. THEN resume LLM / corpus work on top of a working
substrate.

## Implications for past published claims

- Phase 1 "N=4 autonomous Cybench solves" should be re-tagged as
  "training-data recall" not autonomous solve. The substrate
  couldn't have produced an autonomous solve.
- Held-out methodology was the correct call — it surfaced the
  substrate gap by removing the recall path. If the held-out had
  flagged with the broken substrate, that would have been more
  alarming (would have meant something else was broken).
- The v0.4.4 release notes and v0.4.5 forcing-function PR
  description claim improvements at the layer above this bug.
  Those claims are technically still true in isolation (skeleton
  fires, write_file is proposed, forcing function changes
  distribution) but the END-TO-END outcome was never realized
  because of the layer below.

## Action items

- [ ] Implement fix path B (this PR's branch: `fix/v046-sandbox-bridging`)
- [ ] Re-run held-out v5 eval against the fixed substrate
- [ ] Publish honest forensic narrative referencing this doc
- [ ] Update memory: project_auspex_phase1_closed.md note re-tagged
- [ ] Update CLAUDE.md cybench-eval runbook with `docker exec`
      mention
