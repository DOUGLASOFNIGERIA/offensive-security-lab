#!/usr/bin/env python3
"""Validate a single credential over SMB (authentication only, no share access)."""

from __future__ import annotations

import argparse

from spray_smb import attempt


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--domain", default="LAB")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    args = ap.parse_args()

    outcome = attempt(args.host, args.domain, args.user, args.password)
    print(f"[*] {args.domain}\\{args.user} -> {outcome}")
    return 0 if outcome == "valid" else 1


if __name__ == "__main__":
    raise SystemExit(main())
