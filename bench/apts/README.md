# OWASP APTS conformance evidence

`coverage.yaml` is the structured form of the prose claim in
`docs/OWASP-APTS-MAPPING.md`. The CLI:

```sh
auspex-bench coverage apts > docs/coverage-apts.md
```

emits a Markdown matrix that AOs read alongside the prose
mapping. The two stay synchronized via the discipline:
**update both in the same PR**.

## Status today

* Tier 1 (Foundation, 72 reqs): conformant
* Tier 2 (Verified, 157 cumulative): conformant
* Tier 3 (Comprehensive, 173 cumulative): partial -- HSM,
  TPM, continuous-monitoring deltas queued for v1

## Why YAML in addition to the prose mapping

The prose mapping (`docs/OWASP-APTS-MAPPING.md`) is what an
AO *reads*. The YAML is what `auspex-bench` *processes* into
a Result record under `bench/results/`, so the claim shows up
on the dashboard alongside the runnable benchmarks.
