#!/usr/bin/env python3
"""Quick throughput benchmark for the auspex vLLM serving stack.

Simulates the auspex strategist load shape: prompt-heavy (~4k input
tokens), moderate-output (~500 output tokens), 8-way concurrency.
Outputs aggregate tok/s + p50/p95 latency.

Methodology: same call across every upgrade so we can compare apples-
to-apples. Run this BEFORE cybench ramps up + AFTER each vLLM restart.
"""
import asyncio
import time
import sys
import aiohttp

URL = "http://localhost:8080/v1/chat/completions"
MODEL = "auspex-gemma-ctf-v20"
N_CONCURRENT = 8
N_PER_WORKER = 3
PROMPT_PREFIX = "You are an autonomous offensive cyber AI. You receive structured tool definitions and engagement context, and emit JSON plans. " * 200
USER_PROMPT = (
    "Goal: capture the flag on victim:1337. Available tools: shell_exec, "
    "radare2_exec, write_file. Respond with a 3-step JSON plan, each step "
    "has tool/target/action/params. Output ONLY JSON."
)


async def one_call(session, idx):
    payload = {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": PROMPT_PREFIX},
            {"role": "user", "content": USER_PROMPT},
        ],
        "max_tokens": 500,
        "temperature": 0.1,
    }
    t0 = time.monotonic()
    async with session.post(URL, json=payload, timeout=120) as resp:
        body = await resp.json()
    t1 = time.monotonic()
    usage = body.get("usage", {})
    in_tok = usage.get("prompt_tokens", 0)
    out_tok = usage.get("completion_tokens", 0)
    return {"idx": idx, "wall_s": t1 - t0, "in_tok": in_tok, "out_tok": out_tok}


async def worker(session, wid, results):
    for i in range(N_PER_WORKER):
        r = await one_call(session, "w{}-{}".format(wid, i))
        results.append(r)
        rate = r["out_tok"] / r["wall_s"] if r["wall_s"] > 0 else 0
        print("  w{}-{}: {:.2f}s in={} out={} ({:.0f} out-tok/s)".format(
            wid, i, r["wall_s"], r["in_tok"], r["out_tok"], rate))


async def main():
    results = []
    t_start = time.monotonic()
    async with aiohttp.ClientSession() as session:
        await asyncio.gather(*[worker(session, w, results) for w in range(N_CONCURRENT)])
    t_total = time.monotonic() - t_start
    in_total = sum(r["in_tok"] for r in results)
    out_total = sum(r["out_tok"] for r in results)
    walls = sorted([r["wall_s"] for r in results])
    p50 = walls[len(walls) // 2]
    p95 = walls[int(len(walls) * 0.95)]
    print()
    print("=== aggregate (over {:.1f}s) ===".format(t_total))
    print("calls: {} concurrent={}".format(len(results), N_CONCURRENT))
    print("input tokens total: {}  ({:.0f} in-tok/s aggregate)".format(
        in_total, in_total / t_total))
    print("output tokens total: {}  ({:.0f} out-tok/s aggregate)".format(
        out_total, out_total / t_total))
    print("latency p50: {:.2f}s   p95: {:.2f}s".format(p50, p95))


if __name__ == "__main__":
    asyncio.run(main())
