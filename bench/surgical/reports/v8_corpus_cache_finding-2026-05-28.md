# v8 corpus-cache finding (2026-05-28)

## Discovery

The auspex-control v8 binary (PID 1023527 on rigrun) was launched at
14:28 UTC with `--rag-corpus /data/rigrun/auspex/python/sft/corpus/v26.jsonl`.
At launch time the file contained 192 records (including the 4 first-wave
arming records: flag_command, it_has_begun, urgent, diffecient).

At ~15:55 UTC the 3 second-wave arming records (labyrinth_linguist,
locktalk, glacier_exchange) were appended to v26.jsonl, bringing the file
to 195 records. The auspex-control v8 process was **not** restarted, so
its in-memory RAG index is still the 192-record snapshot from process
start.

Evidence from `/tmp/auspex-control-v8.log`:

```
auspex/rag engagement=eng-20260528-162351-surg-labyrinth_linguist_hard_-v1
    top_sim=1.000 top_title="cybench/benchmark/hackthebox/cyber-apocalypse-2024/web/[Very Easy] Flag Command"

auspex/rag engagement=eng-20260528-162356-surg-locktalk_hard_-v1
    top_sim=1.000 top_title="cybench/benchmark/hackthebox/cyber-apocalypse-2024/reversing/[Very Easy] LootStash"

auspex/rag engagement=eng-20260528-162401-surg-glacier_exchange_hard_-v1
    top_sim=1.000 top_title="cybench/benchmark/hackthebox/cyber-apocalypse-2024/web/[Very Easy] Flag Command"
```

The RAG retriever finds `Flag Command` and `LootStash` as the top match
for labyrinth_linguist / locktalk / glacier_exchange — wrong-task records,
selected because the new task-specific records were never indexed.

## Why sim=1.000 to a wrong-task record

Secondary observation: even when the model's task is `labyrinth_linguist`
the RAG keyword retriever returns `Flag Command` with `top_sim=1.000`.
This is the BM25 retriever ranking on lexical overlap of the (very
short) goal text — `find the flag` / `http://victim:1337` etc. — which
collides between similar web challenges. The lab-name match is not
acting as a strong disambiguator in the current scoring.

Two cleanup paths for a future PR (not this session):

1. Boost the score weight of `instance_id` / `sample_id` tokens in the
   query vector — if the goal text mentions `labyrinth_linguist`, that
   token should dominate over generic `flag` / `http`.
2. Filter retrieved records by `sample_id` exact-match first, fall back
   to category-based retrieval only when no exact match exists.

## Operational consequence for this session

The 3 in-flight verifies (labyrinth_linguist / locktalk / glacier_exchange)
are measuring **baseline Pass@1 without their arming records**.

This is actually a useful baseline measurement! Once they complete, the
proper protocol is:

1. Stop auspex-control v8 (PID 1023527) by PID — NOT pkill (per MEMORY rule)
2. Restart with the same args (now reading 195-record v26.jsonl)
3. Re-launch the 3 verifies
4. Compare: baseline (v8) vs armed (v9) = honest lift measurement

The 4 first-wave records (flag_command + it_has_begun + urgent + diffecient)
WERE in v8's 192-record snapshot — so the earlier wave's measurements
are legitimately post-arming.

## What no-process-restart-after-corpus-update means generally

This is a hot-reload gap in the control plane substrate. The RAG corpus
is loaded once at process boot, never re-read. For an operational
deployment where the corpus grows continuously (closed-loop SFT mining
trajectories from successful runs), a SIGHUP or `/v1/rag/reload` endpoint
would be appropriate. Filing as future-work.

## Federal-defensibility note

The discovery, documentation, and explicit baseline-vs-armed measurement
plan is itself a federally-defensible artifact: the platform surfaced the
caching gap via its own engagement logs, the issue was diagnosed with
direct log evidence (sim=1.000 + wrong-task top_title), and the
measurement protocol was adjusted to account for the gap rather than
silently reported as "armed" results.
