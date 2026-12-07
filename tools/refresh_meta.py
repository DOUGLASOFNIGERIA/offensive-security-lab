#!/usr/bin/env python3
"""Recompute the evidence hashes in every labs/*/evidence/_meta.json.

`write_meta.py` hashes the evidence at the end of each lab, but
`tools/sanitize.py` rewrites the text files afterwards (ANSI stripping, path
normalisation). Without this step the hashes in the committed metadata would
not match the committed files. Run it after sanitize and before the report.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META_GLOB = os.path.join(ROOT, "labs", "*", "evidence", "_meta.json")


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    metas = sorted(glob.glob(META_GLOB))
    if not metas:
        print("[refresh] no _meta.json files found")
        return 0

    for meta_path in metas:
        ev = os.path.dirname(meta_path)
        with open(meta_path, encoding="utf-8") as fh:
            meta = json.load(fh)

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
                "text": os.path.splitext(name)[1].lower() in {
                    ".txt", ".log", ".json", ".csv", ".tsv", ".md", ".yaml", ".yml"
                },
            })

        meta["evidence"] = files
        meta["evidence_bytes"] = sum(item["bytes"] for item in files)
        with open(meta_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(meta, fh, indent=2)
            fh.write("\n")
        print(f"[refresh] lab {meta.get('lab', '?')}: {len(files)} files, "
              f"{meta['evidence_bytes']} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
