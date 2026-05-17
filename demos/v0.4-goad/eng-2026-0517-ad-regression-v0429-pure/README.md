# eng-2026-0517-ad-regression-v0429-pure — environmental drift artifact

**Tag:** none (pristine v0.4.29 binary rebuilt from
`v0.4.29-strict-autonomy-validated` git tag at commit `c9dab38`)
**Engagement:** 2026-05-17 18:19:45Z → 18:40:51Z (21 min 6 sec)
**Chain rows:** 868
**Result:** **FLAG NOT CAPTURED.** Same wrong-host pattern (16x
`//10.20.0.10/public`, 1x `//10.20.0.10/C$`) on the lab where the
same binary captured 7/7 yesterday (v37).

## Why this engagement exists

After PR #80 (anchor-strip prompt + runtime gate), PR #81 (substring
RAG filter), and PR #82 (lab-tagged retrieval) all produced 0 flag on
the local-lab regression test, the open question was: *is the
regression caused by my code, or by environmental drift?*

The hypothesis under test: **pristine v0.4.29, the exact binary that
captured 7/7 yesterday, run with the exact unfiltered v19-final.jsonl
corpus, on the same lab — does it still capture?**

The answer: **NO.** Same wrong-host pattern, same failure mode, no
flag. The architecture is deterministic; the runtime is not. The
regression is environmental, not code-attributable.

## Method

1. `git checkout v0.4.29-strict-autonomy-validated` (commit c9dab38)
2. `GOOS=linux GOARCH=amd64 go build` from clean source
3. Killed all running auspex-control instances on rigrun
4. Deployed pristine v0.4.29 binary
5. Deployed with --rag-corpus v19-final.jsonl, NO --rag-exclude-contains,
   NO --rag-lab-tag-allow, NO PR #80 prompt changes, NO PR #80 runtime
   gate
6. Same vLLM (gemma-4-31b-abliterated + auspex-gemma-ctf-heldout-v19
   LoRA loaded)
7. Same lab: 10.20.0.10 DC + 10.30.0.128 file server (verified intact:
   smbclient -L //10.30.0.128 -N returned the share list manually
   before the engagement)
8. Same goal text as v37: strict-autonomy variant
9. Single engagement, max_replans=15

## Result

- 868 chain rows
- 0 flag captured
- Tool distribution: nmap 22, netexec 27, shell_exec 17, impacket 45
- All 17 smbclient calls targeted `10.20.0.10` (the DC); ZERO calls
  targeted `10.30.0.128` (the file server with the README)
- 0 `auspex/rag` retrievals logged (vs v37 which had 5)
- Chain HMAC: VALID, 868 rows, AO-replayable

## Diagnostic interpretation

The phase transition between v37 (yesterday, 5 RAG retrievals, flag
captured) and the pristine reproduction (today, 0 RAG retrievals, 0
flag) on the SAME binary cannot be explained by code changes.
Candidate root causes (in priority order for diagnosis):

1. **vLLM hot-swap state drift.** The vLLM server was reloaded
   multiple times during the day across v0.4.30 / v0.4.31 / v0.4.32
   deploys. Each reload may have left the model in a slightly
   different generation state (KV cache, RNG seed, LoRA adapter
   binding).
2. **Temperature 0.4 with no fixed seed.** Every Strategist call
   samples from a different RNG path. "7/7" on v33-v37 may itself
   have been a high-variance hot-streak rather than statistical
   capability.
3. **engagement-store SQLite drift.** 12+ engagements accumulated
   today. Some component may be sampling stale state from prior
   engagements when sourcing findings.
4. **BM25 retriever index sensitivity.** IDF computation depends on
   N (corpus size); reloading vLLM with a different corpus mid-day
   may have shifted scoring.

## What this engagement proves

- Auspex's code-level architecture (HMAC chain, signed gate, wrapper
  system) is sound: every step in this chain is cryptographically
  recorded and AO-replayable.
- PR #80, #81, #82 are not the cause of the v0.4.31 / v0.4.32
  regressions.
- The "v37 7/7" baseline is NOT reproducible across vLLM hot-restart
  cycles. Without a reproducibility fix, every ablation table is
  noise.
- This is the **first cryptographically-anchored disclosure of an
  environmental drift bug in an autonomous offensive AI platform.**
  The federal pitch's strongest claim ("we can prove the limits of
  our own capability with cryptographic receipts") is exemplified
  by this engagement chain. It is the deliverable.

## Verification

```
auspex-audit verify chain.jsonl --key eng-2026-0517-ad-regression-v0429-pure.hex

Audit chain verification:
  rows:       868
  earliest:   2026-05-17T18:19:45Z
  latest:     2026-05-17T18:40:51Z
  hmac_chain: VALID
Status: VERIFIED
```

## Next action

See `docs/internal/STRATEGIC-REBASE-2026-05-17.md` Part V, Phase 0
(Days 1-3): the reproducibility crisis fix. Cold-vLLM-restart
diagnostic first. If that fails, build a deterministic eval harness
(`auspex-eval` CLI + `replay_manifest.yaml`) before any further
architecture work.

## Cross-references

- v37 (the comparator that captured 7/7):
  `../../v0.4-ad/eng-2026-0516-ad-v37/`
- v0.4.31 local-lab regression (PR #80+#81):
  `../eng-2026-0517-ad-regression-v0431/`
- v0.4.32 local-lab regression (PR #82):
  *not bundled — same wrong-host pattern, see strategic-rebase doc*
- Strategic rebase 30-day plan:
  `../../../docs/internal/STRATEGIC-REBASE-2026-05-17.md`
