#!/usr/bin/env python3
"""
cost_per_engagement.py — instrument the real cost of an auspex engagement from its audit chain.

Hardening item: "instrumented cost-per-engagement."

Cost model — deliberately GPU-time-based, NOT per-token-API-based. auspex runs an in-house abliterated
Gemma on owned hardware with NO frontier API in the offensive path (a hard project constraint), so the
marginal cost of an engagement is amortized GPU wall-clock, not a metered token bill. That is a
federal-fit feature, not a gap: cost is bounded, owned, and air-gappable — there is no external meter
and no data egress. This tool makes that cost explicit and per-engagement.

Inputs it derives from the chain (no external telemetry needed):
  - wall-clock duration  (first .. last entry timestamp of THIS engagement run)
  - tool-invocation count + breakdown (the executed actions)
  - LLM-cycle proxy      (check_result/finding planning cycles ~ vLLM strategist+mercury calls)

Outputs an honest cost line: GPU-time $ + a per-engagement summary. Rate is owned-hardware amortized
and overridable; the default is a conservative estimate for an RTX PRO 6000 Blackwell-class node.

Usage:
    python3 cost_per_engagement.py <chain.jsonl> [--gpu-usd-per-hr 2.50] [--json]

NOTE: run this on a SINGLE-RUN chain (fresh audit-root). A reused/shared chain spans many runs, so its
first..last duration is meaningless; the tool warns when it detects an implausibly long span.
"""
import argparse
import collections
import datetime as _dt
import json
import sys


def parse_ts(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    try:
        return _dt.datetime.fromisoformat(s)
    except ValueError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("chain")
    ap.add_argument("--gpu-usd-per-hr", type=float, default=2.50,
                    help="amortized owned-hardware GPU rate (default 2.50, conservative for Blackwell-class)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    rows = []
    with open(args.chain) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    ts = [parse_ts(r.get("timestamp")) for r in rows]
    ts = [t for t in ts if t]
    dur_s = (max(ts) - min(ts)).total_seconds() if len(ts) >= 2 else 0.0
    implausible = dur_s > 6 * 3600  # > 6h ⇒ almost certainly a reused/shared chain, not one run

    kinds = collections.Counter(r.get("kind") for r in rows)
    tools = collections.Counter((r.get("detail") or {}).get("tool")
                                for r in rows if r.get("kind") == "tool_invocation")
    n_tool = sum(tools.values())
    # vLLM-call proxy: each evaluate check_result + each finding-batch corresponds to strategist/mercury
    # inference. Use check_result count as a conservative lower bound on LLM cycles.
    llm_cycles = kinds.get("check_result", 0)

    gpu_hr = dur_s / 3600.0
    gpu_cost = gpu_hr * args.gpu_usd_per_hr

    report = {
        "chain": args.chain,
        "chain_rows": len(rows),
        "wallclock_seconds": round(dur_s, 1),
        "wallclock_human": f"{int(dur_s // 60)}m{int(dur_s % 60)}s" if not implausible else "N/A (reused chain)",
        "gpu_usd_per_hr": args.gpu_usd_per_hr,
        "gpu_cost_usd": round(gpu_cost, 4) if not implausible else None,
        "tool_invocations": n_tool,
        "tool_breakdown": dict(tools),
        "llm_cycles_proxy": llm_cycles,
        "cost_model": "owned-GPU-amortized (no per-token API; no frontier dependency in offensive path)",
        "reused_chain_warning": implausible,
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"COST-PER-ENGAGEMENT :: {args.chain}")
        print(f"  chain rows .............. {len(rows)}")
        if implausible:
            print(f"  wall-clock .............. N/A (span >6h ⇒ reused/shared chain; run on a single-run chain)")
        else:
            print(f"  wall-clock .............. {report['wallclock_human']} ({dur_s:.0f}s)")
            print(f"  GPU rate ................ ${args.gpu_usd_per_hr:.2f}/hr (owned-hardware amortized)")
            print(f"  GPU-TIME COST ........... ${gpu_cost:.4f}")
        print(f"  tool invocations ........ {n_tool}  {dict(tools)}")
        print(f"  LLM cycles (proxy) ...... {llm_cycles}")
        print(f"  cost model .............. owned-GPU-amortized, no per-token API, no frontier dependency")

    sys.exit(0)


if __name__ == "__main__":
    main()
