#!/usr/bin/env python3
"""Normalise captured evidence before it is committed.

* strips ANSI colour codes and carriage returns
* rewrites machine-specific absolute paths
* refuses to publish anything that looks like a live credential

Evidence in this repository is produced by the lab run and is expected to
contain lab hashes and lab passwords. What must never appear is a real
GitHub token, cloud key or private key - so those patterns are hard failures.
"""

from __future__ import annotations

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
SECRET_PATTERNS = {
    "github_token": re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b"),
    "aws_access_key": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
}
PATH_PATTERNS = [
    (re.compile(r"/home/runner/work/[^/\s]+/[^/\s]+"), "<repo>"),
    (re.compile(r"/github/workspace"), "<repo>"),
    (re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s]+[\\/]+AppData[\\/]+Local[\\/]+Temp[\\/]+[^\\/\s]+"), "<tmp>"),
    (re.compile(r"/tmp/tmp\.[A-Za-z0-9]+"), "<tmp>"),
]
TEXT_SUFFIXES = {".txt", ".log", ".json", ".csv", ".tsv", ".md", ".yaml", ".yml", ".sh"}
SKIP_NAMES = {"evidence-manifest.json", "lab-report.md", "summary.json"}


def clean(text: str) -> str:
    text = ANSI.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    for pattern, replacement in PATH_PATTERNS:
        text = pattern.sub(replacement, text)
    out = []
    for line in text.split("\n"):
        if len(line) > 4000:
            line = line[:4000] + " ... [line truncated]"
        out.append(line.rstrip())
    return "\n".join(out).rstrip("\n") + "\n"


def main() -> int:
    scanned = 0
    changed = 0
    failures = []

    for root_name in ("labs", "reports"):
        for dirpath, _dirnames, filenames in os.walk(os.path.join(ROOT, root_name)):
            for name in filenames:
                if os.path.splitext(name)[1].lower() not in TEXT_SUFFIXES:
                    continue
                if name in SKIP_NAMES:
                    continue
                path = os.path.join(dirpath, name)
                if not os.path.isfile(path):
                    continue
                # newline="" keeps CRLF as-is so the comparison below can see it
                # and rewrite the file with LF. Universal-newline reading would
                # hide the difference and leave CRLF on disk.
                with open(path, encoding="utf-8", errors="replace", newline="") as fh:
                    original = fh.read()
                scanned += 1
                for label, pattern in SECRET_PATTERNS.items():
                    if pattern.search(original):
                        failures.append(f"{os.path.relpath(path, ROOT)}: looks like a {label}")
                cleaned = clean(original)
                if cleaned != original:
                    with open(path, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(cleaned)
                    changed += 1

    print(f"[sanitize] scanned {scanned} text files, rewrote {changed}")
    for failure in failures:
        print(f"[!] secret scan: {failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
