#!/bin/bash
# Start the v5 Tier-B auspex-control cleanly (detached). Run on rigrun.
exec /tmp/auspex-control-v0.7-tierb-v7 serve \
  --listen :9090 \
  --vllm-url http://localhost:8080 \
  --vllm-model auspex-gemma-ctf-v25 \
  --store /data/rigrun/auspex/store/engagements.db \
  --audit-root /data/rigrun/auspex/chains \
  --audit-key-dir /data/rigrun/auspex/keys \
  --operator-pubkey /data/rigrun/auspex/config/keys/operator.pub.pem \
  --approver-keys /data/rigrun/auspex/config/approvers \
  --auth-tokens /data/rigrun/auspex/config/auth-tokens.txt \
  --rag-corpus /data/rigrun/auspex/python/sft/corpus/v26.jsonl \
  --rag-license-allow apache-2.0,cc-by,cc0,mit \
  --enable-verifier PlaceholderTokenCheck \
  --enable-reflexion
