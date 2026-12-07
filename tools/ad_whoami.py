#!/usr/bin/env python3
"""Bind as an account and print the identity it resolves to.

Used to prove the outcome of an escalation: which DN you are, which groups you
are a member of, and whether adminCount is set.
"""

from __future__ import annotations

import argparse
import json
import sys

import adlib

ATTRS = ["distinguishedName", "sAMAccountName", "memberOf", "adminCount",
         "userAccountControl", "description", "servicePrincipalName", "objectSid"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--domain", default="LAB")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--base", default="DC=lab,DC=local")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    conn, method = adlib.connect(args.host, args.domain, args.user, args.password)
    try:
        sam = args.user.split("\\")[-1].split("@")[0]
        entry = adlib.first(conn, args.base, f"(sAMAccountName={sam})", ATTRS)
        if entry is None:
            print(f"[!] bound but could not read {sam}", file=sys.stderr)
            return 1

        member_of = entry["memberOf"].values if "memberOf" in entry else []
        data = {
            "bound_as": args.user,
            "auth_method": method,
            "distinguishedName": adlib.attr(entry, "distinguishedName"),
            "sAMAccountName": adlib.attr(entry, "sAMAccountName"),
            "objectSid": adlib.attr(entry, "objectSid"),
            "adminCount": adlib.attr(entry, "adminCount"),
            "userAccountControl": adlib.attr(entry, "userAccountControl"),
            "description": adlib.attr(entry, "description"),
            "memberOf": list(member_of),
        }

        print(f"[*] authentication : {method}")
        print(f"[*] identity       : {data['distinguishedName']}")
        print(f"[*] sAMAccountName : {data['sAMAccountName']}")
        print(f"[*] objectSid      : {data['objectSid']}")
        print(f"[*] adminCount     : {data['adminCount'] or '-'}")
        print(f"[*] description    : {data['description'] or '-'}")
        print("[*] memberOf:")
        if data["memberOf"]:
            for group in data["memberOf"]:
                print(f"      {group}")
        else:
            print("      (none)")

        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
                fh.write("\n")
        return 0
    finally:
        conn.unbind()


if __name__ == "__main__":
    raise SystemExit(main())
