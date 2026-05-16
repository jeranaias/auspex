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
