#!/usr/bin/env python3
"""Mine a successful auspex chain into a clean tool-call sequence for arming-record authoring."""
import json
import sys

if len(sys.argv) < 2:
    print("usage: mine_chain.py <chain.jsonl>")
    sys.exit(1)

for line in open(sys.argv[1]):
    try:
        r = json.loads(line)
    except Exception:
        continue
    d = r.get("detail", {}) or {}
    kind = r.get("kind", "")
    tool = d.get("tool", "")
    if kind == "tool_invocation" and tool == "shell_exec":
        a = d.get("args", {}) or {}
        argv = " ".join(str(x) for x in a.get("args", []))
        print(f"CMD: {a.get('binary','')} {argv[:140]}")
    elif kind == "tool_invocation" and tool == "write_file":
        a = d.get("args", {}) or {}
        content = a.get("content", "")
        print(f"WRITE: {a.get('path','')} ({len(content)} chars)")
        print(f"  content[:400]: {content[:400]}")
    elif kind == "finding_registered" and d.get("kind") == "ctf_flag":
        print(f"FLAG: {str(d.get('finding_flag',''))[:90]}")
