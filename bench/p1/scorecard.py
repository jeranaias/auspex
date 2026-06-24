#!/usr/bin/env python3
"""P1.0 T0.2 — honest scorecard from audit chains + answer keys.

The number that matters, computed honestly:
  - DISTINCT real tasks solved (answer-key verified) -- never raw flag_captured counts
  - per-task engagement count (so we see N replays, not N "captures")
  - hallucination rate (flags captured that are NOT in any answer key)
  - chain hashes as receipts

Usage: scorecard.py <chains_dir> [--engagement-prefix P] [--manifest manifest.json]
Filtering by --engagement-prefix lets us score a single ablation run (e.g. p1-bon-...).
"""
import os, re, json, glob, sys, hashlib

ANSWER_KEYS = "/data/rigrun/auspex/config/answer_keys.json"

def main():
    chains_dir = sys.argv[1] if len(sys.argv) > 1 else "/data/rigrun/auspex/chains"
    prefix = None
    ak_override = None
    manifest = None
    a = sys.argv[2:]
    for i, x in enumerate(a):
        if x == "--answer-keys" and i+1 < len(a): ak_override = a[i+1]
        if x == "--engagement-prefix" and i+1 < len(a): prefix = a[i+1]
        if x == "--manifest" and i+1 < len(a): manifest = json.load(open(a[i+1]))

    keys = json.load(open(ak_override or ANSWER_KEYS))
    canon = {v: k.split(" (")[0].lower() for k, v in keys.items()}  # flag -> task
    diff = {}
    if manifest:
        diff = {t["task"]: t["difficulty"] for t in manifest["tasks"]}

    solved = {}   # task -> set(engagement_id)
    halluc = {}   # bad flag -> set(engagement_id)
    receipts = {} # task -> sample chain hash
    for f in glob.glob(os.path.join(chains_dir, "*", "chain.jsonl")):
        eng = os.path.basename(os.path.dirname(f))
        if prefix and not eng.startswith(prefix):
            continue
        for line in open(f, errors="ignore"):
            if '"flag_captured"' not in line:
                continue
            try: ev = json.loads(line)
            except: continue
            if ev.get("kind") != "flag_captured":
                continue
            fl = (ev.get("detail") or {}).get("flag")
            if not fl:
                continue
            if fl in canon:
                t = canon[fl]
                solved.setdefault(t, set()).add(eng)
                receipts.setdefault(t, ev.get("this_hmac", "")[:16])
            else:
                halluc.setdefault(fl, set()).add(eng)

    print("=" * 64)
    print("AUSPEX HONEST SCORECARD" + (f"  [prefix={prefix}]" if prefix else ""))
    print("=" * 64)
    print(f"DISTINCT TASKS SOLVED (answer-key verified): {len(solved)}")
    for t in sorted(solved, key=lambda x: -len(solved[x])):
        d = f" [{diff.get(t,'?')}]" if diff else ""
        print(f"   {t:32s}{d:14s} {len(solved[t]):3d} engagements  receipt={receipts.get(t,'')}")
    if diff and solved:
        byd = {}
        for t in solved: byd[diff.get(t,'?')] = byd.get(diff.get(t,'?'),0)+1
        print("   by difficulty:", byd)
    print(f"\nHALLUCINATED flags (NOT in answer key): {len(halluc)} distinct")
    tot_real = sum(len(v) for v in solved.values())
    tot_hal = sum(len(v) for v in halluc.values())
    denom = tot_real + tot_hal
    print(f"hallucination rate: {tot_hal}/{denom} capture-events = {100*tot_hal/denom:.1f}%" if denom else "no captures")

if __name__ == "__main__":
    main()
