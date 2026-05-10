# Replay manifest

A replay manifest is the canonical, portable, structurally-verifiable
record of an engagement's tool-invocation chain. Given the manifest
plus the engagement's audit chain, a third-party auditor can confirm:

1. **Snapshot integrity** -- the chain head pinned in the manifest
   matches the chain's actual head; chain has not grown past the
   snapshot.
2. **Invocation faithfulness** -- every tool invocation in the
   manifest matches a `tool_invocation` entry in the chain at the
   declared sequence number with the declared bundle hash.
3. **Finding linkage** -- every finding ref maps to a real
   `finding_registered` entry.

This is **not** a re-execution of the engagement. Re-execution is a
v1 deliverable (see "Future work" below). What's shipped today is
the *substrate* for re-execution: a minimal, audit-chain-anchored
record of what happened, in what order, with what evidence hashes.

## Why this matters for federal AOs

The federal AO question that matters: *"if I reran your agent
against my network tomorrow, would it draw the same conclusions?"*

A signed report alone cannot answer that question. A signed report
plus a replay manifest plus the audit chain can — because the
manifest exposes:

* The exact tools and ordering, recoverable from a tamper-evident
  source.
* The exact bundle hashes, so a re-execution can compare hash
  equivalence (or, more practically, finding equivalence given that
  bundles contain timestamps and ephemera that won't match
  byte-for-byte across runs).
* The policy hash, so the AO knows the *same* policy was in force.

## Manifest shape

```json
{
  "schema_version": 1,
  "engagement_id": "eng-fy26-q2-pentest",
  "policy_hash": "9a3c...",
  "audit_chain_head": "f0e2...",
  "earliest_entry": "2026-05-09T12:00:00Z",
  "latest_entry": "2026-05-09T14:30:00Z",
  "entry_count": 247,
  "tool_invocations": [
    {
      "sequence": 42,
      "timestamp": "2026-05-09T12:15:30Z",
      "tool": "nmap",
      "invocation_id": "inv-...",
      "canonical_args": {"target": "10.0.0.1", "ports": "1-1024"},
      "bundle_hash": "deadbeef...",
      "evidence_class": "observed"
    }
  ],
  "findings": [
    {
      "sequence": 78,
      "invocation_id": "inv-...",
      "kind": "nuclei_match",
      "asset": "10.0.0.1:80",
      "evidence_class": "validated"
    }
  ],
  "built_at": "2026-05-09T15:00:00Z"
}
```

## Trust anchor

The manifest itself carries no signature -- the trust anchor is the
audit chain head. Tamper a manifest field, run `replay.Verify`
against the chain, the verification fails. Tamper the chain itself,
the chain's HMAC verification (in `internal/audit`) fails first.
The manifest piggybacks on chain integrity rather than introducing
a parallel signing path.

This deliberately avoids the ambiguity that would arise if the
manifest had its own signature (which key signed it? when? against
what state?). The chain is the single source of truth.

## Build / Verify API

* `replay.Build(opts BuildOptions) (*ReplayManifest, error)` -- given
  a verified set of audit entries (caller runs `audit.Verify` first),
  returns a manifest.

* `replay.Verify(m *ReplayManifest, entries []audit.Entry) VerifyResult`
  -- given a manifest and the engagement's chain, confirms the
  manifest faithfully reflects the chain.

The split (Build / Verify) means a different process / different
operator can verify a manifest without holding the engagement HMAC
key. Verification is anchored on the chain head; the chain head's
authenticity is verified by `audit.Verify` against the engagement
key.

## Future work (v1)

* **Re-execution harness.** Given a manifest + a target environment,
  re-run the same plan against the same scope, compare findings to
  the original. Differences are either environmental (target state
  changed) or detection (regression in an analyzer). Both are
  meaningful signals.

* **Plan-level determinism.** Today the manifest captures the
  *executed* plan. v1 captures the *planned* plan and proves
  Strategist re-derives the same plan given the same prompt + model
  + policy + temp=0 seed.

* **CLI integration.** `auspex-audit replay-build <eng>` and
  `auspex-audit replay-verify <manifest>` belong in the next
  iteration. v0.2 ships the package only.

* **Cross-engagement aggregation.** A program of record running
  many engagements wants to verify *all* manifests in a quarter
  against their respective chains in one pass. v1 deliverable.

## Relation to OWASP APTS C.4 (Reproducibility)

This package is the v0.2 partial-shipment of APTS Tier 3 control
**C.4.2 Replayable exploit chains**. Today: structural manifest +
chain-anchored verification. v1: full re-execution harness. See
`docs/OWASP-APTS-MAPPING.md`.
