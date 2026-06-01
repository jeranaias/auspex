# v0.8 Self-Play Engine (Thread 4)

The highest-leverage item in the v0.8 program: auto-generate randomized AD
labs, run engagements against them, harvest the audit chains as training data,
and retrain — so the model learns **transferable tradecraft** instead of the
fixed anchors of one home lab. This is what structurally fixes GOAD-0/5: when
no anchor (domain, hostname, credential, share, flag) is constant across labs,
there is nothing for the model to overfit to.

## The loop

```
for seed in 1..N:
  1. GENERATE   auspex-labgen --seed $seed --out-dir build/selfplay
                 -> lab-$seed.json (full spec)        [provisioner + answer key]
                 -> policy-$seed.yaml (unsigned scope) [signable engagement policy]
                 -> stdout: hint-stripped engagement goal

  2. PROVISION  stand up the lab from lab-$seed.json   [INFRA — KVM/Terraform; not in this PR]
                 randomized: domain, hostnames, IPs, creds, shares, flag

  3. SCOPE      auspex-policyc sign policy-$seed.yaml --key operator.pem \
                   --signed-by user-selfplay -o policy-$seed.signed.yaml
                auspex-engagement create/authorize/activate  (from the signed policy)

  4. RUN        POST /run with the hint-stripped goal (networks + objective only)
                 — strict-autonomy framing (cf. v37): a solve proves generalization,
                   not anchor recall.

  5. HARVEST    python3 python/sft/closed_loop_miner.py --chain <chain>.jsonl \
                   --out corpus-selfplay-$seed.jsonl     [reuses the existing miner]
                python3 python/sft/corpus_judge.py ...    [LLM-as-judge filter]
                 — score against lab-$seed.json's FlagValue (answer-key cross-check).

  6. ACCUMULATE cat corpus-selfplay-*.jsonl > corpus-selfplay.jsonl
```

Then, **at a vLLM-down maintenance window** (this is the only GPU step; it
interrupts the RigRun client):

```
  7. RETRAIN    python3 python/sft/train_lora.py --corpus corpus-selfplay.jsonl ...
  8. HOT-SWAP   load the new LoRA on vLLM; re-run GOAD cross-substrate to measure lift.
```

## What ships in this PR

Steps **1 (generate)** and the scaffolding for **3/5 (scope/harvest)** — all
no-GPU, no-infra, fully unit-tested:

- `internal/labgen/` — the deterministic, anchor-varied lab generator.
  `Generate(seed)` is a pure function of its seed; distinct seeds vary every
  memorizable anchor (proven by `TestGenerate_AnchorsVaryAcrossSeeds`).
  `PolicyYAML()` emits a valid signable scope; `EngagementGoal()` is the
  hint-stripped objective; `IntendedKillChain()` seeds the answer-key scorer.
- `cmd/auspex-labgen` — CLI wrapping the generator for the harness.

## What is deliberately NOT in this PR

- **Provisioning (step 2):** standing up real VMs from a spec is infra
  (KVM/libvirt or Terraform) — a separate, heavier change. The spec is
  designed to be the provisioner's single input.
- **Retrain (steps 7-8):** needs a GPU / vLLM-down window. The corpus is
  built and judged up to that line; the retrain is a human-scheduled step.

## Why this is the moat, not just a feature

A competitor on a closed frontier API cannot do closed-loop training on its
own engagements — the weights aren't theirs to fine-tune. auspex's audit chain
is both the proof artifact AND the training corpus, and labgen makes that
corpus effectively infinite and non-overfittable. Every self-play engagement
makes the next one better, on labs nobody hand-built.
