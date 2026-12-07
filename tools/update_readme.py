#!/usr/bin/env python3
"""Refresh the status block in the root README from the captured evidence.

The README keeps a hand-written lab table (what each lab demonstrates) and one
generated block with the last measured result. Keeping the generated part small
means the front page always shows real, tool-produced status without the README
being rewritten wholesale by CI.
"""

from __future__ import annotations

import glob
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
START = "<!-- LAB-STATUS:START -->"
END = "<!-- LAB-STATUS:END -->"
BADGE = {"pass": "PASS", "partial": "PARTIAL", "fail": "FAIL", "reference": "REFERENCE"}


def load() -> list[dict]:
    labs = []
    for path in sorted(glob.glob(os.path.join(ROOT, "labs", "*", "evidence", "_meta.json"))):
        with open(path, encoding="utf-8") as fh:
            meta = json.load(fh)
        meta["_dir"] = os.path.basename(os.path.dirname(os.path.dirname(path)))
        labs.append(meta)
    return sorted(labs, key=lambda m: m["lab"])


def block(labs: list[dict]) -> str:
    if not labs:
        return (f"{START}\n_No run recorded yet. The table below is written by the "
                f"first green CI run._\n{END}")

    lines = [START, "", "| Lab | Technique | Status | Checks | Evidence |", "| --- | --- | --- | --- | --- |"]
    for meta in labs:
        passed = sum(1 for c in meta["checks"] if c["ok"])
        total = len(meta["checks"])
        checks = f"{passed}/{total}" if total else "-"
        lines.append(
            f"| {meta['lab']} | [{meta['title']}](labs/{meta['_dir']}/) "
            f"| **{BADGE.get(meta['status'], meta['status'])}** | {checks} "
            f"| [evidence](labs/{meta['_dir']}/evidence/) |"
        )
    generated = max((m.get("generated_at", "") for m in labs), default="")
    lines.append("")
    lines.append(f"_Last measured: {generated} - regenerate with `bash labs/run-all.sh`._")
    lines.append(END)
    return "\n".join(lines)


def main() -> int:
    with open(README, encoding="utf-8") as fh:
        text = fh.read()
    if START not in text or END not in text:
        raise SystemExit(f"README is missing the {START} / {END} markers")

    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    new = head + block(load()) + tail

    with open(README, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(new)
    print("[readme] status block refreshed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
