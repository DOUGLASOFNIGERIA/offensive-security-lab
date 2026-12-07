#!/usr/bin/env python3
"""Read the domain SID - or one account's SID - over LDAP."""

from __future__ import annotations

import argparse
import sys

import adlib


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--domain", default="LAB")
    ap.add_argument("--user", default="Administrator")
    ap.add_argument("--password", default="Passw0rd!2026")
    ap.add_argument("--base", default="DC=lab,DC=local")
    ap.add_argument("--sam", default="", help="resolve this sAMAccountName instead of the domain SID")
    args = ap.parse_args()

    conn, method = adlib.connect(args.host, args.domain, args.user, args.password)
    try:
        if args.sam:
            entry = adlib.first(conn, args.base, f"(sAMAccountName={args.sam})",
                                ["objectSid", "distinguishedName"])
            label = args.sam
        else:
            entry = adlib.first(conn, args.base, "(objectClass=domain)",
                                ["objectSid", "dnsHostName"])
            label = "domain"
        if entry is None:
            print(f"[!] {label} object not found", file=sys.stderr)
            return 1
        print(f"[*] bound via {method}", file=sys.stderr)
        print(adlib.attr(entry, "objectSid"))
        return 0
    finally:
        conn.unbind()


if __name__ == "__main__":
    raise SystemExit(main())
