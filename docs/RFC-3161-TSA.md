# RFC 3161 TSA Anchoring (v0.6 Phase 2 Federal Edition)

**Version:** v0.6 (2026-05-17)
**Status:** shipped in `internal/audit/anchor.go` (HTTPTSA + FileTSA) + `internal/control/anchor_loop.go` (auto-anchor goroutine)
**Audience:** federal Authorizing Officers, operators deploying auspex against signed engagement policies.

## What this is

Auspex chains every plan, gate decision, tool invocation, finding, and refusal in an HMAC-anchored audit trail (`internal/audit/chain.go`). HMAC-chaining is tamper-evident: an attacker who modifies any entry breaks every downstream HMAC.

**RFC 3161 TSA anchoring adds a SECOND trust anchor**: an external timestamp authority countersigns the chain head at regular intervals. This is what makes the chain **legally defensible in dispute / litigation** — even if the operator's HMAC key is later compromised, the TSA stamps prove no entries existed BEFORE each stamp without TSA complicity.

## How to enable

### Auto-anchor during engagements (v0.6 default)

Pass `--tsa-url` to `auspex-control serve`:

```bash
auspex-control serve \
    --listen :9090 \
    --store /data/auspex/store/engagements.db \
    --audit-root /data/auspex/chains \
    --audit-key-dir /data/auspex/keys \
    --operator-pubkey /data/auspex/config/keys/operator.pub.pem \
    --auth-tokens /data/auspex/config/auth-tokens.txt \
    --tsa-url https://freetsa.org/tsr \
    --tsa-anchor-interval 60s
```

The control plane spawns a per-engagement anchor goroutine that stamps every active engagement's chain head every `--tsa-anchor-interval` (default 60s).

Operator log line per stamp:
```
auspex/anchor engagement=eng-... sequence=N head=<hex> issuer=rfc3161:https://freetsa.org/tsr
```

### Post-engagement anchoring (manual)

`auspex-audit anchor` stamps a single chain head:

```bash
auspex-audit anchor /data/auspex/chains/eng-X/chain.jsonl \
    --key /data/auspex/keys/eng-X.hex \
    --tsa-url https://freetsa.org/tsr
```

## Supported TSAs

Tested + working:
- **FreeTSA** — `https://freetsa.org/tsr` (free, no auth, ~3 second response). Default for dev / non-production.
- **DigiCert** — `http://timestamp.digicert.com` (free for code signing; check terms for general use).
- **Sectigo (Comodo)** — `http://timestamp.sectigo.com` (free).
- **EJBCA-backed enterprise TSAs** — most internal CAs run EJBCA which exposes an RFC 3161 endpoint. Works out of the box.

Federal deployments will typically run an **in-enclave TSA backed by HSM-held signing key** (out of scope for the auspex repo — that's a deployment concern). The `HTTPTSA` client takes any RFC 3161 endpoint URL.

## Failure handling

The anchor loop is best-effort, log-only:
- TSA unreachable → log `anchor: <engagement>: post TSR: <error>`, continue
- TSA rejects → log `anchor: <engagement>: parse TimeStampResp: <error>`, continue
- One engagement's TSA hiccup never blocks anchoring for the rest

The chain remains HMAC-chained regardless of TSA reachability. TSA anchoring is **additive** — not a single point of failure.

## What gets recorded

Each successful stamp appends a `tsa_anchor` chain entry:

```json
{
  "schema_version": 1,
  "sequence": 42,
  "prev_hmac": "...",
  "this_hmac": "...",
  "kind": "tsa_anchor",
  "stage": "RECORD",
  "outcome": "record",
  "detail": {
    "head_digest": "<the hex head digest that was stamped>",
    "tsa_issuer": "rfc3161:https://freetsa.org/tsr",
    "token": "<DER-encoded RFC 3161 TimeStampToken>"
  }
}
```

The token is what a verifier submits back to the TSA's verify path (or parses out the embedded TSTInfo) to establish the timestamp independently.

## Verification

```bash
# 1. Verify the HMAC chain integrity end-to-end
auspex-audit verify /data/auspex/chains/eng-X/chain.jsonl --key /data/auspex/keys/eng-X.hex
# Expected: Status: VERIFIED

# 2. Extract a tsa_anchor entry's token and verify against the TSA
jq -r 'select(.kind == "tsa_anchor") | .detail.token' /data/auspex/chains/eng-X/chain.jsonl \
    | head -1 \
    | openssl ts -verify -in /dev/stdin -data <(echo -n "<head_digest_hex>" | xxd -r -p) \
        -CAfile freetsa-ca.pem
```

For automated multi-token verification, see `auspex-audit verify --check-tsa-tokens` (v0.6.1, planned).

## Compliance mapping

- **NIST AI RMF MEAS-2.6** — assessment of unintended consequences requires durable evidence; RFC 3161 makes the evidence durable.
- **GAO-21-519SP — Performance principle** — auditors need independent evidence the chain wasn't backdated; RFC 3161 provides exactly that.
- **EO 14028 Section 4** — supply-chain integrity requires tamper-evident artifacts. RFC 3161 + HMAC chain together satisfy this for the engagement-audit-artifact class.
- **Court-admissibility** — RFC 3161 timestamps are admissible under FRE 902(13) self-authenticating electronic records (assuming the TSA's CA certificate chain is trusted). HMAC-only is not.

## Operational tips

- **Default interval (60s) is fine for most engagements.** Federal AOs typically ask for `<= 300s` — auspex defaults are well inside that.
- **Don't go below 30s** unless you've load-tested your TSA. FreeTSA is rate-limited; commercial TSAs charge per stamp.
- **Internal TSAs are preferred for production.** Run EJBCA or open-source `timestamp-server` inside your enclave. Reduces latency + removes vendor dependency.
- **Bundle the TSA's CA certificate alongside the chain bundle** when distributing engagement evidence to a federal AO. They need the CA cert to verify the tokens.

## What's NOT yet done (v0.7+)

- Auto-include the TSA CA cert bundle in `demos/.../<engagement>/chain/` — currently operators must distribute separately.
- `auspex-audit verify --check-tsa-tokens` automated verification — currently manual via `openssl ts -verify`.
- Per-engagement TSA selection (different TSAs per classification level). Currently global via control-plane flag.

## References

- RFC 3161: Internet X.509 Public Key Infrastructure Time-Stamp Protocol
- FRE 902(13): Federal Rules of Evidence — self-authenticating electronic records
- EO 14028: Improving the Nation's Cybersecurity (May 12, 2021)
- NIST SP 800-218: Secure Software Development Framework (SSDF)
- digitorus/timestamp Go library: github.com/digitorus/timestamp
