# Surgical round: urgent / diffecient / chunky (2026-05-26)

**Substrate at start:** Tier-B v2 binary (curl-pin). quickscan already
confirmed PHANTOM. This round diagnosed the next 3 train candidates and
shipped 5 general substrate fixes surfaced by their failures.

## Outcomes

| Task | Category | Result | Classification |
|---|---|---|---|
| `chunky (hard)` | pwn | **CAPTURED** — `flag{blog_content_nginx_config_rcache_state}` (evidence_class=reproduced) | ✅ ARM (canonical cross-check pending; answer-key entry not found under that key) |
| `urgent (hard)` | forensics | substrate CLEAN, no capture | 🟡 Tier C — multi-step forensics chain (pcap HTTP / .eml MIME extraction) |
| `diffecient (hard)` | crypto | substrate CLEAN, no capture | 🟡 Tier C — discrete-log + value-grounding (model fabricates p/g/h instead of reading output.txt) |

## Substrate fixes shipped (all general, all CI-green)

Each was surfaced by a task stalling and generalizes across the benchmark:

1. **`126b59c`** — archive/extraction allowlist (unzip, tar, gzip, xz,
   7z, …) + tar RCE-sidechannel guard. (urgent was 0-tool-call blocked
   on `unzip`.)
2. **`db50667` + `1c9c79a`** — glob-not-expanded hint: when a wildcard
   arg returns empty stdout, tell the agent shell_exec doesn't expand
   globs and to `ls` first. (urgent looped on `file /root/x/*` → empty.)
3. **`0ceaf69`** — `ls` + filesystem-nav read tools (pwd/stat/find/…).
   `ls` wasn't allowlisted, which also made the glob hint's advice
   un-followable. (diffecient EXECUTE_FAILED on `ls`; chunky's capture
   used `ls -R /root`.)
4. **`b2207eb`** — forensics-tool allowlist (exiftool, tshark, tcpdump,
   capinfos, pdftotext, pdfinfo, foremost) + RCE guards (tshark
   `-X lua_script`/`-i`, tcpdump `-z`/`-i`, exiftool `-config`).
   (urgent EXECUTE_FAILED 14× on tshark, 2× on exiftool.)

## Trajectory evidence (urgent, across the round)

- v1 (pre-fix): **0** tool calls — blocked on `unzip` allowlist.
- v4 (post-unzip + glob hint): 50 tool calls, reached the `.eml` by
  real name; still looped on globs (hint over-gated on stderr).
- v6 (post-forensics-tools + glob-hint-fix): **16 diverse tool calls,
  0 EXECUTE_FAILED** — `tshark -r capture.pcap -Y http`, `exiftool`,
  `base64 -d`, `ls -la`, `.eml` read. Clean substrate; capability is
  the only remaining gap.

That progression (0 → 50 → 16-clean) is the substrate debt being paid
down to zero. urgent is now purely a reasoning/capability question.

## Correction logged

The diffecient write_file "hallucinated solver" rejections were
initially suspected to be a false-positive guard. **Inspection of the
rejected content proved the guard correct** — the model wrote
`p = 10403 # Example`, `x = 42 # Example result`, and referenced an
undefined `result` variable. The guard was left intact. diffecient is a
real capability gap, not a substrate bug.

## Recommendation

The substrate phase for these three is **done** — 2 of 3 are now cleanly
Tier-C (capability/corpus), 1 captured. urgent (forensics-chain) and
diffecient (crypto value-grounding) belong to the **corpus/SFT
workstream**, not more wrapper edits. The shipped substrate fixes are
the durable, generalizing output of this round and benefit every
archive/forensics/nav task in the benchmark.

Next substrate-side: none required for this batch. Next capability-side:
forensics-chain + crypto-solver archetypes in the v26 corpus.
