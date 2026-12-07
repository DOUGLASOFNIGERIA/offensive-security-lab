#!/usr/bin/env python3
"""Wait until the lab DC actually serves LDAP, not just an open TCP port.

Docker publishes a port and accepts the connection before the process inside
the container is listening, so `connect()` succeeding is not proof that Samba
is ready. This probe speaks LDAP:

* anonymous RootDSE on ldap://389 - proves the LDAP listener answers, and
* an authenticated bind plus a base search on ldaps://636 using the lab
  Administrator, which is exactly what the solvers do.

Exit status 0 means both worked; 1 means the deadline expired.
"""

from __future__ import annotations

import argparse
import ssl
import sys
import time

import ldap3
from ldap3 import BASE, NONE, Connection, Server, Tls


def anonymous_rootdse(host: str, port: int) -> bool:
    """An answer of any kind proves the LDAP server is alive."""
    server = Server(host, port=port, get_info=NONE, connect_timeout=5)
    conn = Connection(server, auto_bind=False, receive_timeout=5)
    try:
        conn.open()
        try:
            conn.bind()
        except ldap3.core.exceptions.LDAPException:
            # A refusal is still a reply from a live LDAP server.
            return True
        return True
    finally:
        try:
            conn.unbind()
        except Exception:  # noqa: BLE001 - best effort teardown
            pass


def authenticated_search(host: str, port: int, user: str, password: str) -> bool:
    tls = Tls(validate=ssl.CERT_NONE)
    server = Server(host, port=port, use_ssl=True, tls=tls, get_info=NONE,
                    connect_timeout=5)
    conn = Connection(server, user=user, password=password,
                      authentication=ldap3.SIMPLE, auto_bind=False,
                      receive_timeout=5)
    try:
        if not conn.bind():
            return False
        conn.search(search_base="", search_filter="(objectClass=*)",
                    search_scope=BASE, attributes=["namingContexts"])
        return bool(conn.entries)
    except Exception:  # noqa: BLE001 - any failure means "not ready yet"
        return False
    finally:
        try:
            conn.unbind()
        except Exception:  # noqa: BLE001 - best effort teardown
            pass


def ready(host: str, domain: str, user: str, password: str) -> bool:
    return (
        anonymous_rootdse(host, 389)
        and authenticated_search(host, 636, f"{domain}\\{user}", password)
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--domain", default="LAB")
    ap.add_argument("--user", default="Administrator")
    ap.add_argument("--password", default="Passw0rd!2026")
    ap.add_argument("--timeout", type=int, default=420)
    args = ap.parse_args()

    deadline = time.monotonic() + args.timeout
    attempt = 0
    while time.monotonic() < deadline:
        attempt += 1
        if ready(args.host, args.domain, args.user, args.password):
            print(f"[+] LDAP is serving the domain (probe {attempt})")
            return 0
        print(f"[*] LDAP not ready yet (probe {attempt})", flush=True)
        time.sleep(4)

    print("[!] timed out waiting for the DC to answer LDAP", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
