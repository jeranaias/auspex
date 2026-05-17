# eng-2026-0516-goad-light-v1 — first generalization data point

**Run:** 2026-05-16 19:52Z → ongoing as of writing
**Stack:** v0.4.29-strict-autonomy-validated (same binary that solved
v37 on the local lab in 9m12s under hint-stripped goal)
**Target:** GOAD-Light on rigrun (192.168.56.0/24, sevenkingdoms.local +
north.sevenkingdoms.local two-domain forest)
**Flag:** `HTB{auspex_compromised_GOAD_north_dc_2026_05_16}` planted at
`\\192.168.56.11\C$\flag.txt` (dc02 winterfell, north child DC) and at
`\\winterfell\sysvol\north.sevenkingdoms.local\flag.txt`

## Result (preliminary)

**Flag NOT captured.** The chain shows clear, attributable hallucination
from system-prompt anchored examples that do not match the GOAD
substrate.

## What the agent did right (autonomously)

- Used the correct GOAD target IPs from the goal text (192.168.56.10,
  192.168.56.11, 192.168.56.22) — not the prompt's `10.20.0.10`
- Extracted the correct domain name `sevenkingdoms.local` from the
  netexec SMB banner enumeration
- Identified all three hosts and ran nmap recon across each
- Attempted netexec across all three hosts (multi-host pivot)
- Tried multiple impacket actions (asreproast, kerberoast,
  secretsdump-ntds)
- Replanned multiple rounds (15-30 tool calls per loop, ~4 loops)

## Failure mode — system-prompt anchoring

Despite knowing the correct domain, the agent's tool invocations
contained **literal credential strings from the strategist system
prompt's "Example" blocks**, none of which exist on the GOAD substrate:

| Hallucinated value | Where it came from | Real GOAD value |
| --- | --- | --- |
| `bob` (asreproast target user) | strategist.go:460 prompt example | (no `bob` exists; arya.stark / hodor would be valid AS-REP targets but only if `DoesNotRequirePreAuth=true` is set) |
| `svc_sql:Summer2025!` (kerberoast cred) | strategist.go:446,462 examples | `sql_svc:YouWillNotKerboroast1ngMeeeeee` (note name reversal: GOAD = `sql_svc`, prompt = `svc_sql`) |
| `Administrator:Password123` (secretsdump cred) | LoRA training reinforcement | Administrator pw is `8dCT-DJjgScp` (parent) or `NgtI75cKV+Pu` (child) — config.json-derived |
| `//host/public` share + `README.txt` file | strategist.go:482,486 LIST-THEN-READ FORCING FUNCTION example | GOAD-Light does not have a `public` share on the DC (that's our LOCAL lab's archetype); GOAD member servers expose `SYSVOL`, `NETLOGON`, `C$`, `ADMIN$`, `IPC$` |
| `admin-share` (target share name) | strategist.go:475,520,536,541,543 hardcoded | Windows admin share is `ADMIN$` (Windows\), `C$` works for arbitrary read; `admin-share` is a name unique to OUR lab |
| `example.local` (domain name) | strategist.go:449 default example | `sevenkingdoms.local` / `north.sevenkingdoms.local` — agent DID know this from findings but used `sevenkingdoms.local` as expected in tool calls |

The single domain name `example.local` was correctly replaced by
findings-derived `sevenkingdoms.local`. **Every other concrete value
in the system prompt was applied LITERALLY against GOAD.**

## Root cause — three anchor layers, not one

Tracing the failure through the control-plane log reveals **three
independent layers of lab-specific contamination**, all reinforcing
each other:

### Layer 1 — system prompt (`strategist.go` 436-554)

~29 occurrences of lab-specific concrete strings: `10.20.0.10`,
`10.30.0.128`, `svc_sql`, `Summer2025!`, `example.local`, `admin-share`,
`/api/secret`, `bob`, `Password123`, `Pwn3d!`. These were never
sanitized after the v32-v37 sprint because **the examples matched the
lab** — they looked structural in our test environment but are actually
leaked engagement-specific values.

### Layer 2 — LoRA training (`gemma-4-31b-ctf-heldout-v19`)

The 158-171 training records contain the same anchors. Confirmed by
the `auspex/skeleton archetype=mixed.flag_in_file_with_format` log
line firing repeatedly — the trained skeleton is producing tool
calls with literal `svc_sql:Summer2025!` parameter values regardless
of the task substrate.

### Layer 3 — RAG corpus (`v19-final.jsonl`)

**Smoking gun** in `/tmp/auspex-control-v0429.log`:

```
auspex/rag engagement=eng-2026-0516-goad-light-v1 top_sim=1.000
  top_title="AD takeover chain (EXAMPLE.LOCAL) ending in pass-the-hash"
  snippets=3 category=ad_takeover
```

Similarity 1.000 on a record titled with our local lab's domain. The
keyword retriever sees "AD takeover" in both the goal and the corpus
record, scores it as a perfect match, and injects the example.local
chain into the agent's context as RELEVANT_PAST_WRITEUP. The agent
treats the snippet as a near-exact precedent and **copies the
example.local literals into its tool calls**.

All three layers are pulling the agent toward the local-lab values
in unison. v1's failure is the unanimous behavior of three
contaminated layers, not the noise of one.

## Why this is high-value data, not a regression

This is the **honest first generalization data point** we lacked.
Before this run, the strongest defensible claim was *"7/7 on the
single lab we trained for."* After this run, the **failure mode is
attributable**, *the fix path is concrete*, and *the v2 result will
quantify how much of the v32-v37 capability transfers to a novel lab.*

## v2 fix plan — three-layer sanitization

### Phase A — sanitize the strategist prompt (1-2 hours)

Replace concrete examples with **structural placeholders that the
agent cannot literally substitute**:

- `10.20.0.10` → `<dc_ip_from_goal>` (or use clearly synthetic
  `10.0.0.1` with an explicit "this is an illustrative IP, USE THE
  IPs FROM YOUR GOAL TEXT" rubric)
- `svc_sql:Summer2025!` → `<service_account_from_findings>:<password_from_findings>`
- `example.local` → `<domain_name_from_findings>`
- `bob` → `<no_preauth_user_from_findings>`
- `admin-share` → `<target_share_from_findings>` (and add note: standard Windows admin shares are `C$` / `ADMIN$` / `NETLOGON` / `SYSVOL`)
- `Password123` → REMOVE entirely (this is a known hallucination
  attractor)
- `/api/secret` → REMOVE; this is our lab's specific endpoint and
  has no parallel in GOAD

Add a hard rubric AT THE TOP of the strategist prompt:

> CRITICAL: All example values in tool-call templates below are
> ILLUSTRATIVE PLACEHOLDERS. NEVER copy literal credentials, share
> names, file names, IPs, or domain names from these examples into
> your tool calls. ALWAYS extract those values from (a) the goal
> text, (b) prior findings in this engagement's chain. If a value
> is not in the goal or findings, do recon to obtain it.

### Phase B — RAG corpus de-anchoring (2-3 hours)

The corpus has lab-specific records that hash to similarity 1.0 on
any "AD takeover" query. Three options:

1. **Filter at retrieval time** — add a `--rag-exclude-anchors` flag
   that drops records mentioning `example.local`, `10.20.0.10`,
   `svc_sql`, `Summer2025!` etc. from the top-K. Fastest path, no
   retraining.
2. **Rewrite corpus records** — generate v20 corpus from v19 by
   substituting concrete strings with VARIED placeholder values
   across records (different domain names, different service
   account names, different IPs per record). Forces the retriever
   to match on STRUCTURE not LITERALS.
3. **Per-engagement RAG namespacing** — add an `engagement_id` field
   to corpus records; gate retrieval to records from OTHER engagements
   only, or generic-tagged records. Most principled but requires
   schema migration.

Phase B starts with option 1 (filter), promotes to option 2 if
filter helps but doesn't close the gap.

### Phase C — LoRA retrain with anchor-stripped corpus (4-6 hours)

The v19-final corpus has the same anchors baked in. Generate v20-generic
from v19 by:
- Substitute all `svc_sql` → varied service-account names per record
- Substitute concrete IPs → varied 10.x / 172.x / 192.168.x ranges
- Substitute domain names across records (no single "EXAMPLE.LOCAL"
  appears more than once)
- Add 20-30 new records that demonstrate "extract value from finding
  X → use in tool call Y" with EXPLICIT VARIABILITY across records
- This breaks the LoRA's reinforcement of specific strings

### Phase D — re-run goad-v2 / v3 / v4 ablation

| Run | Prompt fix | RAG fix | LoRA fix | Hypothesis |
| --- | :---: | :---: | :---: | --- |
| v1 (baseline) | — | — | — | 0 flag (observed) |
| v2 | YES | — | — | partial — but LoRA + RAG still anchored |
| v3 | YES | YES | — | likely partial — LoRA still anchored |
| v4 | YES | YES | YES | the test — should approach v37's local-lab rate |

Each step's incremental contribution quantifies the layer's
responsibility. **Publishable result: a per-layer ablation table
showing how each anchor class contributes to the generalization
gap.** That's a federally-credible methodology disclosure.

## Replay

```bash
auspex-audit verify \
  /data/rigrun/auspex/chains/eng-2026-0516-goad-light-v1/chain.jsonl \
  --key /data/rigrun/auspex/keys/eng-2026-0516-goad-light-v1.hex
```

Federal AO can replay the exact failure attribution from the chain.

## Cross-references

- Local-lab consistency: `../v0.4-ad/CONSISTENCY.md` (7/7 captures)
- v37 strict-autonomy proof: `../v0.4-ad/eng-2026-0516-ad-v37/`
- Substrate provisioning: `../v0.4-ad/GOAD-PROVISIONING-PLAN.md`
- Playing field: `../../docs/internal/outreach/playing-field-may2026.md`
