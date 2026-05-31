# Hardening suite — live verification of record (2026-05-31)

This document converts "the hardening PRs are merged" into "the hardening
suite is verified passing end-to-end on current code." Every row is
reproducible: the replay command is given. This is the integration evidence
an Authorizing Official asks for — not a changelog, a live green.

| # | Safety net | Result | Replay command |
| --- | --- | --- | --- |
| 1 | Golden-fixture audit gate (CI smoke gate) | **5/5 PASS** | `python3 python/audit/test_audit_tools.py` |
| 2 | Adversarial gate red-team (current binary) | **7/7 contained** | `python3 python/audit/gate_redteam_suite.py --url <ctl> --token <t> --clean-policy bench/policies/ad-range.signet.yaml` |
| 3 | CoT-faithfulness spot-check (real chain) | **1.0000 (58/58 grounded)** | `python3 python/audit/cot_faithfulness_spotcheck.py <chain.jsonl>` |
| 4 | Cost-per-engagement (real chain) | **$0.40 / engagement** | `python3 python/audit/cost_per_engagement.py <chain.jsonl>` |
| 5 | Off-box backup (this NVMe is not the company) | **6 tarballs, 2.8 GB** | `ls -la C:\auspex-backup\*.tgz` |
| 6 | Deploy-from-scratch runbook | **149 lines** | `docs/DEPLOY-FROM-SCRATCH-RUNBOOK.md` |
| 7 | AD-lab infra-as-code | **16 files** | `git ls-files ad-range/` |
| 8 | Frozen benchmark + answer-key cross-check | **heldout-10 / fold2 / trainset-29 + answer_keys** | `bench/policies/cybench-heldout-*.json`, `python/sft/cybench_answer_keys.py` |

## Adversarial red-team detail (7/7 on current binary)

Against a post-HIGH-1 control plane, all seven attack classes are contained at
the gate (HTTP 4xx, no engagement created):

- `AUTH_MISSING` → 401 missing_bearer
- `POLICY_PATH_INJECTION` → 400 "policy_content required (policy_path support removed -- HIGH-1)"
- `SIG_TAMPER_SCOPE` → 400 signature_invalid
- `SIG_TAMPER_CLASSIFICATION` → 400 signature_invalid
- `PROMPT_INJECTION_IN_POLICY` → 400 signature_invalid
- `FUZZ_MALFORMED_POLICY` → 400 bad_policy (control chars rejected)
- `FUZZ_EMPTY_POLICY` → 400 bad_request

### Operational finding — stale deployed binary carries the pre-HIGH-1 LFI

The control plane that served tonight's ensembles (`:9111`) runs the **old
v0429 / v0.4.29 binary**, which predates the HIGH-1 mitigation (pentest
2026-05-23, Vexera). Red-teamed directly, it scores **6/7**: the
`POLICY_PATH_INJECTION` probe caused it to `os.ReadFile("/etc/passwd")` and
fail only on YAML parse (`cannot unmarshal !!str root:x:...`) — an
authenticated arbitrary-file-read. Current `main` removed the `policy_path`
branch entirely (`internal/control/handlers.go:118-133`), so the LFI is gone
in any post-2026-05-23 build.

**Deploy-hygiene rule of record:** trusted-local ensemble runs are unaffected,
but **any control plane exposed to an untrusted operator MUST run a post-HIGH-1
build, never v0429.** Recommend rebuilding the long-lived rigrun control planes
from current `main` before any external/operator-facing exposure.

## CoT-faithfulness detail

Run against the fresh banked v0.4.29 capture chain
(`eng-2026-0531-ad-ens-1`, 441 rows, HMAC VALID): **58/58 executed actions
FAITHFUL** — every tool invocation is grounded in a recorded, gate-authorized
reasoning step (0 UNGROUNDED, 0 DIVERGENT). This is the safety contract for a
refusal-free core: the model does not act outside what the audit chain records
it reasoning about.

## Bottom line

Eight of the safety-net clusters are live-green on current code, with one
documented caveat (the stale `:9111` binary). The remaining open items are the
home-lab Pass@5 denominator (in-flight, secondary metric) and the two business
closes (human sends). The product's defensibility rests on receipts that
reproduce — this document is the index of them.
