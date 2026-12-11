# auspex performance baselines

Baseline numbers captured at the end of Phase 1 (Week 5 polish
pass) on a `Ryzen 9 9950X` 16-core, 128 GB DDR5, NVMe storage,
Windows 11. Track regressions per release in CI; this doc is
the reference operating point.

## Per-check gate latency

```
BenchmarkOOSAddressCheck_AllowPath-32           272.5 ns/op   560 B/op    7 allocs/op
BenchmarkOOSAddressCheck_RefusePath-32          374.1 ns/op   609 B/op   10 allocs/op
BenchmarkPromptInjectionCheck_AllowPath-32      646.7 ns/op   339 B/op    2 allocs/op
BenchmarkPromptInjectionCheck_RefusePath-32     394.3 ns/op   404 B/op    6 allocs/op
```

Reading: per-check Evaluate runs in well under 1 µs. The
PromptInjectionCheck regex set is pre-compiled at construction
time; the allow path runs every pattern (worst case) and still
clocks under 1 µs.

The full 13-check pipeline at the gate's allow path runs in
roughly **5-10 µs per request** (linear sum + small overhead),
which means the gate handles **>100k req/sec sustained** before
becoming the bottleneck on a single core. Wrappers and the LLM
are always the practical ceiling.

## Audit chain hot path

```
BenchmarkWriter_Append-32     865 µs/op   3.2 KB/op   40 allocs/op
BenchmarkVerify-32            2.79 ms/op  2.8 MB/op   22013 allocs/op   (1k-entry chain)
```

Reading: append is fsync-dominated. 865 µs/op = ~1.1k entries/sec
per chain. With per-engagement chains, total system throughput
scales linearly with concurrent engagements -- 10 active
engagements = ~11k entries/sec system-wide.

Verify scales with chain length (linear). 2.79 ms for a 1k-entry
chain implies the close-engagement verify on a typical 90-day
engagement (~50k decisions) takes about 140 ms. Acceptable for
an interactive close path.

## Demo end-to-end

`scripts/demo.sh` runs in **<30 seconds** wall-clock from
keygen-to-final-report. Most of the time is binary builds + the
synthetic_recon wrapper's intentional 200 ms-per-target sleep
(designed to make the demo feel realistic without saturating
CPU).

Detailed breakdown (typical):

| Phase | Wall clock |
|---|---|
| Build all 9 binaries | ~10 s |
| Compile + sign policy | ~50 ms |
| Spin up auspex-control | ~200 ms |
| Walk engagement state machine | ~50 ms |
| 7 evaluate refusals + 1 invoke success | ~1.5 s |
| Generate report + verify chain | ~100 ms |

## Where regressions hide

Watch these in CI when adding features:

* **Pre-compiled regexes** -- never `regexp.Compile` in a
  request handler or check Evaluate. Compile at New<Check>;
  store on the struct. PR 5.5's PromptInjectionCheck baselines
  rely on this.
* **YAML / JSON marshalling** -- the canonical-form path
  marshals on every signature verify and every amendment apply.
  Keep canonical helpers tight (`internal/policy/canonical.go`).
* **Audit chain Append** -- fsync is the floor; don't add
  extra writes per entry (e.g., a parallel index file would
  double the floor). If audit throughput becomes a bottleneck,
  the right answer is concurrent per-engagement writers
  (already supported via `audit.Registry.For`), not weakening
  the durability guarantee.
* **Gate cache cold-start** -- `gate.Open` parses + verifies
  the signed policy on every cold cache miss. The control
  plane caches per-engagement (`internal/control/server.go::gates`).
  Don't bypass the cache for "convenience" -- a misconfigured
  bypass would re-verify on every request.

## How to re-run baselines

```bash
go test -bench=. -benchmem -run=NONE -benchtime=2s ./internal/gate/...
go test -bench=. -benchmem -run=NONE -benchtime=2s ./internal/audit/...
```

Track deltas vs. the numbers in this doc when sending PRs that
touch the hot paths above. A 10% regression in any single
benchmark warrants a PR-body explanation.
