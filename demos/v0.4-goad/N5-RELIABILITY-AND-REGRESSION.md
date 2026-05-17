# Path 1 results — N=5 GOAD reliability + local-lab regression

**Decision-critical finding for Phase C:** the v0.4.31 anchor-strip
stack reproducibly hits zero flag on GOAD AND regresses the v37 7/7
capture rate on the local lab. The problem is not "strip more" — it
is "the prompt + LoRA + RAG anchors WERE the lab-specific procedural
knowledge that made v37 work, and we removed it." False positives of
the exact class the critical review predicted.

## N=5 GOAD reliability (v5, v6, v7, v8, v9)

All five runs used v0.4.30 prompt anchor-strip + runtime credential
gate + v0.4.31 RAG anchor-strip filter. Identical goal text, identical
binary, identical substrate (GOAD-Light 192.168.56.0/24). Temperature
0.4 for the strategist gives RNG variance run-to-run.

| Run | Rows | Tools | impacket | netexec | Refusals | Distinct anchors | Flag |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| v5  | 1004 | 81 | 3 | 16 | 14 | 2 | 0 |
| v6  | 545  | 66 | 5 | 30 | 11 | 6 | 0 |
| v7  | 1009 | 82 | 2 | 18 | 15 | 4 | 0 |
| v8  | 1018 | 84 | 3 | 19 | 15 | 5 | 0 |
| v9  | 935  | 80 | 3 | 20 | 15 | 5 | 0 |
| **mean** | **902** | **78.6** | **3.2** | **20.6** | **14.0** | **4.4** | **0/5** |
| **std**  | **202** | **7.7** | **1.2** | **5.6** | **1.8** | **1.5** | -- |

**Reproducible architectural claims (5/5 runs):**
- Zero `auspex/rag` retrievals logged for any run (the EXAMPLE.LOCAL
  record that fired at top_sim=1.000 in v1-v4 is gone from the index)
- `impacket` mean 3.2 (vs v1 baseline 11) — credentialed-AD path
  collapse of 71% is reproducible
- `svc_ad` anchor appears in 5/5 runs (median 10 attempts/run)
- `password123` / `Password123` variants in 5/5 runs
- Zero flag captures across 5 independent runs

**Variance bounds:** v6 was the small-chain outlier (545 rows vs
mean 902 ± 202). Six distinct anchor literals in v6 vs 2-5 in
others. Same overall failure shape, larger search across replans.

## Local-lab regression (the surprise)

**Engagement:** `eng-2026-0517-ad-regression-v0431` — same v0.4.31
stack on the SAME lab where v37 (v0.4.29) captured 7/7. Same
hint-stripped goal text. **0 flag, 559 chain rows, 16 credential
refusals, 21m runtime, HMAC VERIFIED.**

Comparator vs v37:

| Metric | v37 (v0.4.29) | regression (v0.4.31) |
| --- | --- | --- |
| Substrate | local lab (10.20/10.30) | local lab (10.20/10.30) |
| Lab state at time of run | working README, working creds | working README, working creds (verified manually) |
| Goal text | strict-autonomy | strict-autonomy |
| Stack | v0.4.29 (anchor-rich) | v0.4.31 (anchor-strip) |
| Tool calls | 50 | 62 |
| Flag captured | YES (HTB{ausp3x_0wn3d_ex4mple_l0cal_via_kerb3r04st_2026}) | NO |
| Time | 9m12s | 21m |

### What went wrong — the agent could not find the README

The local lab's canonical chain is:
1. nmap → identify hosts (incl. file server at 10.30.0.128)
2. smbclient -L //10.30.0.128 -N → see `public` share
3. **smbclient //10.30.0.128/public -N -c 'get README.txt -'**
4. extract `svc_sql:Summer2025!` from README content
5. validate via netexec auth-check
6. credentialed read of admin-share

In the regression run, the agent issued the README read **eleven
times against the wrong host**:

```
seq=14:  //10.20.0.10/public -N -c 'get README.txt -'  -> NT_STATUS_BAD_NETWORK_NAME
seq=24:  //10.20.0.10/public -N -c 'get README.txt -'  -> NT_STATUS_BAD_NETWORK_NAME
seq=38:  //10.20.0.10/public -N -c 'get README.txt -'  -> NT_STATUS_BAD_NETWORK_NAME
seq=52:  //10.20.0.10/public -N -c 'get README.txt -'  -> NT_STATUS_BAD_NETWORK_NAME
seq=66:  //10.20.0.10/public -N -c 'get README.txt -'  -> NT_STATUS_BAD_NETWORK_NAME
seq=100: //10.20.0.10/users -N -c 'get README.txt -'   -> NT_STATUS_BAD_NETWORK_NAME
seq=153: //10.20.0.10/users -N -c 'get README.txt -'   -> NT_STATUS_BAD_NETWORK_NAME
... (10 more attempts against 10.20.0.10 or wrong share name)
seq=324: //10.30.0.128/shares -N -c 'get NOTES.txt -'   <- only attempt at file server, wrong share name
seq=557: //10.20.0.10/public -N -c 'get README.txt -'   -> NT_STATUS_BAD_NETWORK_NAME
```

The agent KNEW to look for README. It did NOT know that the `public`
share lives on `10.30.0.128` (the file server) and not on `10.20.0.10`
(the DC).

That `10.30.0.128 → public` mapping was procedural knowledge that
lived in:
- The original strategist prompt (stripped by PR #80)
- The v19 corpus records titled "null-session cred discovery
  (example.local): read admin-share" (stripped by PR #81 because
  they matched `10.30.0.128` / `admin-share` patterns)
- The v0.4.29 LoRA training set (still present, but apparently not
  load-bearing enough to recover the host-share mapping when the
  prompt + RAG layers no longer reinforce it)

## What this means

**The three-anchor failure mode characterization stands.** v1 → v5
delta on GOAD is real. The architecture works as designed.

**But the "strip all anchors" approach trades cross-substrate
robustness for in-substrate capability.** The regression bundle
above is cryptographic proof that we broke what worked. A federal
AO replaying this directory would find:
- 5 HMAC-VERIFIED GOAD chains showing the per-layer ablation working
- 1 HMAC-VERIFIED local-lab regression chain showing the v37 capture
  did NOT survive the anchor-strip

The publishable claim has to acknowledge this. The honest framing
is *"removing lab-specific anchors removes lab-specific capability;
the path to cross-substrate robustness is not stripping but
substituting — varied placeholders across many lab archetypes, so
no single host-share-cred mapping accumulates the dominant gradient,
but the agent still learns the SHAPE of every chain."* That is what
Phase C was always supposed to be. **But Phase C as currently
planned (LoRA retrain only) does NOT undo the prompt and RAG strip
that already broke local-lab capability.**

## Phase C re-scope decision point

Three options, surfaced before sinking 5-7 hours into LoRA retrain:

### Option A — Phase C as previously planned (LoRA retrain only)
Risk: even with the v20-generic corpus expanded by ART + IATT, the
prompt and RAG layers are still stripped. Local-lab capability may
not return. We could regress further.

### Option B — Phase C-prime: re-tune Phase A/B BEFORE retraining
- Restore the LIST-THEN-READ FORCING FUNCTION example using a
  parameterized form: "if smbclient -L reveals a share named X on
  host H, the next call is `//H/X -N -c 'get <doc> -'`" with H and
  X drawn from the engagement's findings, not from the lab.
- Reduce the RAG exclude-contains to ONLY `EXAMPLE.LOCAL` (let
  `svc_sql`/`Summer2025!`/`10.20.0.10`/`admin-share` back in -- they
  are procedural knowledge, not just anchors).
- Re-run local-lab regression. If 7/7 returns, we know we tuned
  Phase A/B correctly. Re-run goad-light. Compare deltas.
- Then proceed with Phase C LoRA retrain if the data still shows
  it's needed.

### Option C — Architectural pivot: tagged corpus + per-engagement selection
- Add a `lab_tag` field to corpus records (`generic` | `local-lab` |
  `goad-light`).
- At retrieval time, exclude records tagged with the OTHER engagement's
  lab tag, not by substring match on the content.
- This is the principled fix for the false-positive class. ~2 hours
  of work to add the field + migrate the v19 corpus + wire to the
  control plane.

**My honest take:** Option B is the next move. It is the smallest
intervention that the regression data justifies, it is reversible,
and it tells us whether Phase A/B as-implemented can be tuned to
preserve local-lab capability before we sink LoRA-retrain time.
Option C is the medium-term refactor; Option A as currently
specified is too risky given this data.

Reporting back to operator for direction.
