#!/usr/bin/env python3
"""Summarise a Kerberos credential cache (ccache) without leaking key material.

Ticket-cache files are binary and are never committed (`*.ccache` is in
.gitignore). This turns a cache into a small text summary that shows the
principal, the SPNs, the ticket lifetime and the encryption types - the
difference between a ticket obtained from the KDC and one forged offline.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from impacket.krb5.ccache import CCache

ENCTYPE = {
    1: "des-cbc-crc", 3: "des-cbc-md5", 16: "des3-cbc-sha1",
    17: "aes128-cts-hmac-sha1-96", 18: "aes256-cts-hmac-sha1-96",
    23: "rc4-hmac", 24: "rc4-hmac-exp",
}


def ts(value: int) -> str:
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return str(value)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("ccache")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    try:
        cc = CCache.loadFile(args.ccache)
    except Exception as exc:  # noqa: BLE001
        print(f"[!] cannot parse {args.ccache}: {exc}", file=sys.stderr)
        return 1
    if cc is None:
        print(f"[!] empty cache: {args.ccache}", file=sys.stderr)
        return 1

    principal = cc.principal.prettyPrint().decode("utf-8", "replace")
    print(f"cache file      : {args.ccache}")
    print(f"primary principal: {principal}")
    print(f"credential count : {len(cc.credentials)}")

    creds = []
    for index, cred in enumerate(cc.credentials):
        server = cred["server"].prettyPrint().decode("utf-8", "replace")
        client = cred["client"].prettyPrint().decode("utf-8", "replace")
        etype = int(cred["key"]["keytype"])
        times = cred["time"]
        entry = {
            "index": index,
            "client": client,
            "server": server,
            "enctype": ENCTYPE.get(etype, str(etype)),
            "start": ts(times["starttime"]),
            "end": ts(times["endtime"]),
            "renew": ts(times["renew_till"]),
            "flags": f"0x{int(cred['tktflags']):08x}",
            "ticket_bytes": int(cred.ticket["length"]),
            "has_ticket": int(cred.ticket["length"]) > 0,
        }
        creds.append(entry)
        print()
        print(f"[{index}] server      : {server}")
        print(f"    client          : {client}")
        print(f"    enctype         : {entry['enctype']}")
        print(f"    valid           : {entry['start']} -> {entry['end']}")
        print(f"    renew-till      : {entry['renew']}")
        print(f"    ticket bytes    : {entry['ticket_bytes']}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"principal": principal, "credentials": creds}, fh, indent=2)
            fh.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
