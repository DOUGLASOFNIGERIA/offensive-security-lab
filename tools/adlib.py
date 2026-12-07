#!/usr/bin/env python3
"""Small LDAP helpers shared by the lab tooling.

Authentication strategy, in order:
  1. SASL NTLM over LDAP/389   (what Impacket's dacledit uses; Samba supports it)
  2. Simple bind over LDAPS/636 (Samba's self-signed certificate, validation off)

This keeps the tools working whether or not the DC enforces LDAP signing.
"""

from __future__ import annotations

import ssl

import ldap3
from ldap3 import ALL, NONE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException


def _ntlm(host: str, domain: str, user: str, password: str, port: int = 389) -> Connection:
    server = Server(host, port=port, get_info=NONE)
    conn = Connection(server, user=f"{domain}\\{user}", password=password,
                      authentication=ldap3.NTLM, auto_bind=True,
                      receive_timeout=20)
    return conn


def _ldaps(host: str, domain: str, user: str, password: str, port: int = 636) -> Connection:
    # The lab DC uses a self-signed certificate. Do not pass an explicit
    # protocol here: ldap3 builds the SSLContext itself and PROTOCOL_TLS_CLIENT
    # would leave check_hostname enabled, which conflicts with CERT_NONE.
    tls = Tls(validate=ssl.CERT_NONE)
    server = Server(host, port=port, use_ssl=True, tls=tls, get_info=NONE)
    conn = Connection(server, user=f"{domain}\\{user}", password=password,
                      authentication=ldap3.SIMPLE, auto_bind=True,
                      receive_timeout=20)
    return conn


def connect_ldaps(host: str, domain: str, user: str, password: str, port: int = 636) -> Connection:
    """Simple bind over LDAPS only (needed for unicodePwd writes)."""
    return _ldaps(host, domain, user, password, port)


def connect(host: str, domain: str, user: str, password: str):
    """Return (connection, method). Raises the last LDAP error on failure."""
    errors = []
    for method, fn in (("ntlm/389", _ntlm), ("ldaps/636", _ldaps)):
        try:
            conn = fn(host, domain, user, password)
            return conn, method
        except LDAPException as exc:  # noqa: PERF203 - two attempts only
            errors.append(f"{method}: {exc}")
        except Exception as exc:  # noqa: BLE001 - socket/SSL errors
            errors.append(f"{method}: {exc.__class__.__name__}: {exc}")
    raise RuntimeError("; ".join(errors))


def first(conn: Connection, base: str, filt: str, attrs: list[str]):
    conn.search(search_base=base, search_filter=filt,
                search_scope=ldap3.SUBTREE, attributes=attrs, size_limit=1)
    if not conn.entries:
        return None
    return conn.entries[0]


def attr(entry, name: str, default=""):
    if entry is None or name not in entry:
        return default
    value = entry[name].value
    if isinstance(value, (list, tuple)):
        return ",".join(str(v) for v in value)
    if isinstance(value, (bytes, bytearray)):
        # ldap3 hands binary attributes back as bytes. A SID is the one that
        # matters for evidence, so render it in the canonical S-1-5-21 form
        # (ticketer needs that string); anything else becomes hex.
        if name.lower() == "objectsid":
            return sid_to_str(value)
        return bytes(value).hex()
    return value


def sid_to_str(value) -> str:
    """Render a binary SID as S-1-5-21-<authority>-<sub>-... ."""
    if isinstance(value, str):
        return value
    data = bytes(value)
    if len(data) < 8:
        return data.hex()
    revision = data[0]
    count = data[1]
    authority = int.from_bytes(data[2:8], "big")
    sub_authorities = [
        int.from_bytes(data[8 + 4 * i:12 + 4 * i], "little") for i in range(count)
    ]
    return "-".join(["S", str(revision), str(authority)] + [str(s) for s in sub_authorities])

