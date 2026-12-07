#!/usr/bin/env python3
"""Aggregate every lab's evidence/_meta.json into a report.

Outputs:
  reports/summary.json             machine-readable status of the whole portfolio
  reports/lab-report.md            human-readable report rendered from the evidence
  reports/evidence-manifest.json   flat list of every committed evidence file
"""

from __future__ import annotations

import glob
import json
import os
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORTS = os.path.join(ROOT, "reports")
BADGE = {"pass": "PASS", "partial": "PARTIAL", "fail": "FAIL", "reference": "REFERENCE"}


def load_labs() -> list[dict]:
    labs = []
    for meta_path in sorted(glob.glob(os.path.join(ROOT, "labs", "*", "evidence", "_meta.json"))):
        with open(meta_path, encoding="utf-8") as fh:
            meta = json.load(fh)
        meta["_dir"] = os.path.basename(os.path.dirname(os.path.dirname(meta_path)))
        labs.append(meta)
    labs.sort(key=lambda m: m.get("lab", ""))
    return labs


def render(labs: list[dict], totals: dict) -> str:
    lines = []
    lines.append("# Active Directory attack lab - evidence report")
    lines.append("")
    lines.append("> Generated from captured tool output by `tools/build_report.py`.")
    lines.append("> Target: a disposable `LAB.LOCAL` Samba AD DC built by the CI pipeline.")
    lines.append("> Nothing in this report was produced against a production system.")
    lines.append("")
    lines.append(f"- Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    lines.append(f"- Labs recorded: {totals['labs']} "
                 f"({totals['pass']} pass, {totals['partial']} partial, "
                 f"{totals['fail']} fail, {totals['reference']} reference)")
    lines.append(f"- Checks passed: {totals['checks_passed']}/{totals['checks_total']}")
    lines.append(f"- Evidence captured: {totals['evidence_bytes']} bytes")
    lines.append("")
    lines.append("## Status")
    lines.append("")
    lines.append("| Lab | Title | Status | Checks | Evidence |")
    lines.append("| --- | --- | --- | --- | --- |")
    for meta in labs:
        passed = sum(1 for c in meta["checks"] if c["ok"])
        total = len(meta["checks"])
        lines.append(
            f"| {meta['lab']} | {meta['title']} | **{BADGE.get(meta['status'], meta['status'])}** "
            f"| {passed}/{total} | {meta['evidence_bytes']} B |"
        )
    lines.append("")

    for meta in labs:
        lines.append(f"## Lab {meta['lab']} - {meta['title']}")
        lines.append("")
        lines.append(f"- Status: **{BADGE.get(meta['status'], meta['status'])}**")
        lines.append(f"- Playbook sections: {', '.join(meta.get('playbook_sections') or []) or '-'}")
        lines.append(f"- Generated: {meta.get('generated_at', '-')}")
        lines.append(f"- Summary: {meta.get('summary', '')}")
        lines.append("")
        if meta["checks"]:
            lines.append("| Check | Result | Detail |")
            lines.append("| --- | --- | --- |")
            for check in meta["checks"]:
                detail = (check.get("detail") or "").replace("|", "\\|")
                lines.append(f"| {check['name']} | {'PASS' if check['ok'] else 'FAIL'} | {detail} |")
            lines.append("")
        if meta["evidence"]:
            lines.append("Evidence files:")
            lines.append("")
            for item in meta["evidence"]:
                lines.append(f"- `{item['name']}` ({item['bytes']} B, sha256 `{item['sha256'][:16]}...`)")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    os.makedirs(REPORTS, exist_ok=True)
    labs = load_labs()
    totals = {
        "labs": len(labs),
        "pass": sum(1 for m in labs if m["status"] == "pass"),
        "partial": sum(1 for m in labs if m["status"] == "partial"),
        "fail": sum(1 for m in labs if m["status"] == "fail"),
        "reference": sum(1 for m in labs if m["status"] == "reference"),
        "checks_total": sum(len(m["checks"]) for m in labs),
        "checks_passed": sum(1 for m in labs for c in m["checks"] if c["ok"]),
        "evidence_bytes": sum(m["evidence_bytes"] for m in labs),
    }
    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "totals": totals,
        "labs": [
            {
                "lab": m["lab"],
                "slug": m["slug"],
                "title": m["title"],
                "status": m["status"],
                "summary": m.get("summary", ""),
                "playbook_sections": m.get("playbook_sections", []),
                "checks_passed": sum(1 for c in m["checks"] if c["ok"]),
                "checks_total": len(m["checks"]),
                "evidence_bytes": m["evidence_bytes"],
            }
            for m in labs
        ],
    }
    with open(os.path.join(REPORTS, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    with open(os.path.join(REPORTS, "lab-report.md"), "w", encoding="utf-8") as fh:
        fh.write(render(labs, totals))

    manifest = {
        "generated_at": summary["generated_at"],
        "files": [
            {
                "path": f"labs/{meta['_dir']}/evidence/{item['name']}",
                "lab": meta["lab"],
                "bytes": item["bytes"],
                "sha256": item["sha256"],
            }
            for meta in labs
            for item in meta["evidence"]
        ],
    }
    manifest["total_bytes"] = sum(item["bytes"] for item in manifest["files"])
    with open(os.path.join(REPORTS, "evidence-manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")

    print(f"[report] {totals['labs']} labs -> reports/lab-report.md "
          f"({totals['pass']} pass, {totals['partial']} partial, {totals['fail']} fail)")
    print(f"[report] {len(manifest['files'])} evidence files, "
          f"{manifest['total_bytes']} bytes -> reports/evidence-manifest.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
