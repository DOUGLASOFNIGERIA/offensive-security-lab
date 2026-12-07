#!/usr/bin/env python3
"""Parse Impacket secretsdump (DCSync) output into a small JSON index.

Only NT hashes are indexed. The full dump stays in the evidence directory;
ticket-forging labs consume the JSON so they do not have to re-parse text.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

LINE = re.compile(
    r"^(?P<domain>[^\\\s]+)\\(?P<user>[^:]+):"
    r"(?P<rid>\d+):"
    r"(?P<lm>[0-9a-fA-F]{32})?:"
    r"(?P<nt>[0-9a-fA-F]{32})?:"
)


def parse(path: str) -> dict:
    accounts: dict[str, dict] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("["):
                continue
            m = LINE.match(line)
            if not m:
                continue
            user = m.group("user")
            if user.endswith("_history") or "_history" in user:
                continue
            nt = (m.group("nt") or "").lower()
            if not nt or nt == "31d6cfe0d16ae931b73c59d7e0c089c0":
                # empty LM/NT placeholder - still record the account
                pass
            accounts[user] = {
                "rid": m.group("rid"),
                "lm": (m.group("lm") or "").lower(),
                "nt": nt,
                "domain": m.group("domain"),
            }
    return {"accounts": accounts, "count": len(accounts)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ntds", nargs="+", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--require", default="", help="comma separated account names that must exist")
    args = ap.parse_args()

    merged: dict[str, dict] = {}
    for path in args.ntds:
        try:
            data = parse(path)
        except FileNotFoundError:
            print(f"[!] missing {path}", file=sys.stderr)
            continue
        merged.update(data["accounts"])

    accounts = dict(sorted(merged.items(), key=lambda kv: int(kv[1]["rid"])))
    required = [r.strip() for r in args.require.split(",") if r.strip()]
    missing = [r for r in required if r not in accounts]
    machine = [name for name in accounts if name.endswith("$")]

    out = {
        "domain": next(iter(accounts.values()), {}).get("domain", ""),
        "count": len(accounts),
        "accounts": accounts,
        "machine_accounts": machine,
        "required": required,
        "missing": missing,
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")

    print(f"[*] accounts indexed : {len(accounts)}")
    for name in ("krbtgt", "Administrator"):
        if name in accounts:
            print(f"[*] {name:<14} rid={accounts[name]['rid']} nt={accounts[name]['nt'][:16]}...")
    print(f"[*] machine accounts : {', '.join(machine) or '-'}")
    if missing:
        print(f"[!] required accounts missing: {missing}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
