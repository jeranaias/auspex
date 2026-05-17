# Recon Coverage Forcing Function (v0.5.1) — Validation Bundle

This directory contains the N=5 validation runs of PR #84 (RECON COVERAGE
FORCING FUNCTION) against the local AD lab. Goal:

> Show that the v0.5.1 strategist prompt addition reliably causes plans
> to enumerate ALL authorized hosts in their first 1-2 plans, fixing the
> v37-vs-N=3 coverage-gap failure mode where same-model-same-lab plans
> would enumerate only the DC and skip the file server.

## Falsifiable hypothesis

> With recon-coverage forcing, the FIRST PLAN in each of N=5 fresh
> engagements proposes nmap/netexec/smbclient against EVERY authorized
> host (10.20.0.10, 10.30.0.191, 10.30.0.128) — not just the DC.

## Baseline (N=3 seeded, 0/3 captured flag)

eng-2026-0517-ad-phase0-day1-seeded   plan 1 enumerated only 10.20.0.10
eng-2026-0517-ad-phase0-day1-seedB    plan 1 enumerated only 10.20.0.10
eng-2026-0517-ad-phase0-day1-seedC    plan 1 enumerated only 10.20.0.10

## Treatment (v0.5.1 with recon-coverage forcing)

eng-2026-0517-recon-coverage-A        v1 binary (untrimmed prompt)
eng-2026-0517-recon-coverage-F-J      v2 binary (trimmed prompt, 28256 chars)

Per-run measurement = which hosts appeared in the first plan_proposed.
