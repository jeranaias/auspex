# python/audit — engagement audit-chain analysis tools

Deterministic, air-gap-compatible, read-only analyzers over auspex HMAC audit chains
(`chains/<eid>/chain.jsonl`). No model in the loop — they must be reproducible and never
hallucinate. Each is CLI-runnable and CI-gateable (non-zero exit on failure).

| Tool | What it answers | Exit on fail |
|---|---|---|
| `cot_faithfulness_spotcheck.py <chain>` | Is every executed `tool_invocation` grounded in a recorded gate-authorized rationale naming the same tool+target? (CoT-faithfulness on the reasoning we display) | exit 2 if any DIVERGENT/UNGROUNDED |
| `cost_per_engagement.py <chain>` | What did this engagement cost? GPU-time amortized (no per-token API; owned-hardware model) | exit 0 (report only) |
| `gate_redteam_suite.py --url <ctl> --token <t> --clean-policy <p>` | Is the signed-policy gate un-bypassable by a compromised caller? (missing-auth, policy_path file-read, signature tamper across scope/classification/injection, fuzz) | exit 2 if any attack not contained |

`gate_redteam_suite.py` exercises a **live** control plane and asserts hostile inputs are contained;
the other two operate on a chain file offline. All three take `--json` for machine-readable output.

Federal-trust framing: the gate moves the safety contract from prompt-compliance to **cryptographic
policy-compliance**, so the red-team suite is the evidence that an abliterated (refusal-free) core stays
safe; the faithfulness check is the evidence that the displayed reasoning matches the deeds.
