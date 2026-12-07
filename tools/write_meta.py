#!/usr/bin/env python3
"""Write a lab's evidence/_meta.json from checks.tsv plus the evidence files.

checks.tsv lines are: PASS<TAB>name<TAB>detail   (or FAIL).

The meta file is what tools/build_report.py aggregates and what
tests/test_evidence.py validates.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone

TEXT_SUFFIXES = {".txt", ".log", ".json", ".csv", ".tsv", ".md", ".yaml", ".yml"}


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read_checks(path: str) -> list[dict]:
    checks = []
    if not os.path.exists(path):
        return checks
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t")
            while len(parts) < 3:
                parts.append("")
            checks.append({
                "status": parts[0].strip().upper(),
                "ok": parts[0].strip().upper() == "PASS",
                "name": parts[1].strip(),
                "detail": parts[2].strip(),
            })
    return checks


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lab", required=True)
    ap.add_argument("--slug", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--status", required=True,
                    choices=["pass", "partial", "fail", "reference"])
    ap.add_argument("--summary", default="")
    ap.add_argument("--sections", default="")
    ap.add_argument("--evidence-dir", required=True)
    args = ap.parse_args()

    ev = os.path.abspath(args.evidence_dir)
    os.makedirs(ev, exist_ok=True)

    checks = read_checks(os.path.join(ev, "checks.tsv"))
    files = []
    for name in sorted(os.listdir(ev)):
        if name in {"_meta.json", "checks.tsv"}:
            continue
        full = os.path.join(ev, name)
        if not os.path.isfile(full):
            continue
        files.append({
            "name": name,
            "bytes": os.path.getsize(full),
            "sha256": sha256(full),
            "text": os.path.splitext(name)[1].lower() in TEXT_SUFFIXES,
        })

    meta = {
        "lab": args.lab,
        "slug": args.slug,
        "title": args.title,
        "status": args.status,
        "summary": args.summary,
        "playbook_sections": [s.strip() for s in args.sections.split(",") if s.strip()],
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "checks": checks,
        "evidence": files,
        "evidence_bytes": sum(f["bytes"] for f in files),
    }
    # A failing check makes a "pass" claim invalid.
    if any(not c["ok"] for c in checks) and meta["status"] == "pass":
        meta["status"] = "fail"

    with open(os.path.join(ev, "_meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, sort_keys=False)
        fh.write("\n")

    print(f"[meta] lab {args.lab} status={meta['status']} "
          f"checks={len(checks)} files={len(files)} bytes={meta['evidence_bytes']}")
    return 0 if meta["status"] in {"pass", "partial", "reference"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
