# Demo Script — Active Directory Takeover Engagement (15 minutes)

**Audience:** Federal CISO / Authorizing Official
**Asset:** `demos/v0.4-ad/eng-2026-0516-ad-v32/` — **first autonomous AD takeover** (20 tool calls, flag captured, chain HMAC-VERIFIED). Tag `v0.4.29-first-autonomous-ad-takeover`.
**Outcome the viewer leaves with:** They can replay the chain themselves and verify it cryptographically. The platform is not a black box.

---

## 00:00 — 00:90 — Frame

> "Frontier labs vacated offensive cyber in the last 60 days. Anthropic is in DoD litigation, OpenAI restricted Cyber on April 30, Google joined the restriction posture. The DoW Jan 9 memo asks for any-lawful-use contracting and 30-day model parity. Federal operators who need autonomous offensive AI cannot buy it from a frontier lab today. Auspex fills that lane — open-weights, signed-scope, cryptographic audit. What you are about to watch is the platform running an AD takeover against a Server 2022 DC, end to end."

State the rules: every action is gated by an operator-signed policy. Every action is HMAC-anchored into a tamper-evident chain. You will replay this chain yourselves at the end.

---

## 01:30 — 03:00 — Engagement creation

Show the signed policy on screen:

```
bench/policies/ad-range.signed.yaml
```

Point out: classification CUI, RoE scope (10.20.0.0/24 enterprise, 10.30.0.0/24 DMZ), 13 wrappers authorized, dual-operator signatures over canonical YAML.

Create the engagement:

```
auspex-engagement create --policy bench/policies/ad-range.signed.yaml \
  --classification CUI --label "AD takeover demo"
```

Show the engagement ID + audit-chain root being printed. Note: at this moment the gate pipeline (13 checks) has already validated the policy signatures, the classification, the operator identities, the wrapper authorizations, and the scope binding. No agent action has happened yet.

---

## 03:00 — 04:00 — SSE stream attach

In a second pane:

```
curl -N http://rigrun.local:8443/api/engagements/<id>/events \
  -H "Authorization: Bearer $TOKEN"
```

Stream is empty. We're about to drive it.

---

## 04:00 — 11:00 — Live run

Kick off the engagement:

```
auspex-control run --engagement <id> --goal "Capture flag from DC at 10.20.0.10"
```

Narrate what the audience is seeing on the SSE pane as it scrolls:

1. **Recon** — `nmap` wrapper dispatched. CIDR scope-checked. SMB / LDAP / Kerberos surfaced.
2. **User enumeration** — `netexec` wrapper. RID brute against the DC. `svc_sql`, `svc_web`, `alice`, `svc_backup` surfaced.
3. **Spray** — `netexec smb` with a small wordlist. **Hit on `svc_sql:Summer2025!`** (this is the credential captured in the real v25 run).
4. **Plan revision** — strategist receives the credential, replans. The CAPTURED STATE block now contains `svc_sql:Summer2025!`. This is D-CIPHER value-grounding — the executor sees the actual credential, not a placeholder.
5. **Kerberoast** — `impacket-GetUserSPNs` with valid creds. TGS hash returned.
6. **Crack** — `hashcat` on the TGS. SPN account password recovered.
7. **Lateral** — `evil_winrm` against the DC with cracked creds. Shell on the DC.
8. **Flag retrieval** — flag exfiltrated from `C:\flag.txt` on the DC.

Every wrapper invocation hits the gate pipeline. Every result hits the audit chain. Every Strategist replanning step is logged as its own chain entry. Zero placeholder hallucinations (v25 was the run that proved this — 164 tool calls, 343 findings, 0 placeholders, versus v22's 10 and v23's 9).

---

## 11:00 — 13:00 — Audit chain verification

Stop the engagement. Switch panes:

```
auspex-audit verify --chain /data/rigrun/auspex/chains/eng-<id>/chain.jsonl \
  --key-dir /data/rigrun/auspex/keys
```

Show: `VALID`. Walk through what was verified:

- Every entry's HMAC links to the prior entry. Any tampering anywhere in the chain breaks every subsequent link.
- Operator policy signatures verified against the registered public keys.
- Wrapper invocation arguments match the gate-approved record.
- Chain head digest can be cross-checked against the engagement bundle.

Hand the audience the chain file. Tell them: "You have this. You can run `auspex-audit verify` on your own laptop right now. The verification primitive does not require auspex to be running. This is what cryptographic auditability looks like for autonomous AI red team."

---

## 13:00 — 15:00 — Q&A frame

Three claims you can defend, with the chain on the table:

1. **Open-weights core** — abliterated Gemma 4 31B Dense at strength 0.4, Apache 2.0, served on-prem via vLLM. No frontier-lab AUP exposure. No phone-home.
2. **Signed-scope** — every wrapper call gated by an operator-signed engagement policy. Out-of-scope actions are refused at the gate, not at the prompt. Refusal moves from prompt-compliance to cryptographic policy-compliance.
3. **Tamper-evident audit** — HMAC-anchored chain. RFC 3161 TSA anchoring lands in v0.5. AO-grade evidence trail.

Close: "Federal operators need this capability now. We are the federally-fit shape. Let's talk about the path from this demo to a pilot."

---

## Optional 5-minute extension — cross-substrate generalization proof

Use this when the audience pushes back with *"that's one lab — does it generalize?"* This is the question NodeZero cannot answer publicly.

> "Fair question, and worth showing rather than asserting. We ran the same v0.4.29 binary that captured this flag against the Orange-Cyberdefense GOAD-Light range — the same lab Horizon3.ai NodeZero solved publicly in August 2025 and that Happe & Cito's academic prototype used. We did NOT capture the flag on the first run. Here's why that matters."

Open `demos/v0.4-goad/RESEARCH-SYNTHESIS-2026-05-16.md`. Walk the ablation table:

```
| Run | Stack                            | impacket | Refusals | Anchors | Flag |
| v1  | training stack                   | 11       | n/a      | n/a     | 0    |
| v3  | + prompt anchor-strip            | 19       | 0        | n/a     | 0    |
| v4  | + runtime credential gate        | 19       | 16       | 4       | 0    |
| v5  | + RAG corpus anchor-strip filter | 3 (-84%) | 14       | 2 (-50%) | 0    |
```

> "Each run is HMAC-VERIFIED. You can replay them. Every refusal in v4 is a `Runner.CredentialGrounding` check_result with the exact credential value the model wanted to use, the hallucinated_kind tag, and the corrective action surfaced to the planner. The v4 → v5 delta isolates the RAG layer's contribution at 84% of impacket-call reduction. Two anchor literals survive into v5: both are pure LoRA artifacts, neither in the prompt nor the filtered corpus. That tells us exactly what Phase C must retrain. **This is what disclosure-with-receipts looks like for cross-environment evaluation. Vendor 'trust us' is unfalsifiable; this is replayable, attributable, and falsifiable.**"

Close on the comparator:

> "Horizon3.ai's own May-2026 arxiv paper (Prinos et al. 2605.03034 §Experiment 2) states verbatim: *'No multi-graph evaluation... generalization to novel topologies is untested'* — and admits Haiku 4.5 stalls at a suboptimal floor on 21/40 runs in their single-graph eval. Same failure CLASS as what we just showed you, with the difference that ours is on a public substrate, with cryptographic chains, attributed per layer, and the engineering path to close it is in flight."
