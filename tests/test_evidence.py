"""Validate committed lab evidence.

These tests are deliberately tolerant of a fresh checkout (no evidence yet):
a documentation-only clone must pass. Once CI has committed evidence they
verify the properties that make the portfolio trustworthy:

* the metadata matches the files on disk (size + sha256),
* a lab cannot claim `pass` while one of its checks failed,
* no binary ticket material is committed,
* nothing in the evidence looks like a live third-party secret.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META_FILES = sorted(glob.glob(os.path.join(ROOT, "labs", "*", "evidence", "_meta.json")))
REPORT = os.path.join(ROOT, "reports", "summary.json")
MANIFEST = os.path.join(ROOT, "reports", "evidence-manifest.json")

STATUSES = {"pass", "partial", "fail", "reference"}
TEXT_SUFFIXES = {".txt", ".log", ".json", ".csv", ".tsv", ".md", ".yaml", ".yml"}
BINARY_SUFFIXES = {".ccache", ".kirbi", ".pfx", ".p12", ".keytab", ".png", ".jpg", ".jpeg", ".gif"}
SECRET_PATTERNS = {
    "github token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    "aws access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "slack token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
}


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def evidence_dirs() -> list[str]:
    return [os.path.dirname(path) for path in META_FILES]


@pytest.mark.parametrize("meta_path", META_FILES, ids=[os.path.basename(os.path.dirname(os.path.dirname(p))) for p in META_FILES])
def test_meta_schema(meta_path: str) -> None:
    meta = load(meta_path)
    for key in ["lab", "slug", "title", "status", "playbook_sections", "checks", "evidence"]:
        assert key in meta, f"{meta_path} missing {key}"
    assert meta["status"] in STATUSES
    assert re.fullmatch(r"\d{2}", str(meta["lab"]))
    assert isinstance(meta["checks"], list)
    assert isinstance(meta["evidence"], list)
    assert os.path.basename(os.path.dirname(meta_path)) == "evidence"


@pytest.mark.parametrize("meta_path", META_FILES, ids=[os.path.basename(os.path.dirname(os.path.dirname(p))) for p in META_FILES])
def test_status_matches_checks(meta_path: str) -> None:
    meta = load(meta_path)
    failed = [c for c in meta["checks"] if not c.get("ok")]
    if meta["status"] == "pass":
        assert not failed, f"lab {meta['lab']} claims pass but has failed checks"
    if meta["status"] == "fail":
        assert failed, f"lab {meta['lab']} is marked fail but all checks passed"
    if meta["status"] == "reference":
        assert not meta["checks"], "a reference lab must not claim execution checks"
        assert "reference" in (meta.get("summary") or "").lower()


@pytest.mark.parametrize("meta_path", META_FILES, ids=[os.path.basename(os.path.dirname(os.path.dirname(p))) for p in META_FILES])
def test_evidence_files_match_metadata(meta_path: str) -> None:
    meta = load(meta_path)
    ev = os.path.dirname(meta_path)
    listed = {item["name"]: item for item in meta["evidence"]}
    actual = {
        name for name in os.listdir(ev)
        if name not in {"_meta.json", "checks.tsv"} and os.path.isfile(os.path.join(ev, name))
    }
    assert set(listed) == actual, f"metadata/disk mismatch in {ev}"

    total = 0
    for name, item in listed.items():
        path = os.path.join(ev, name)
        assert os.path.getsize(path) == item["bytes"], f"size drift: {name}"
        assert sha256(path) == item["sha256"], f"hash drift: {name}"
        total += item["bytes"]
    assert total == meta["evidence_bytes"]


@pytest.mark.parametrize("meta_path", META_FILES, ids=[os.path.basename(os.path.dirname(os.path.dirname(p))) for p in META_FILES])
def test_evidence_is_text_and_clean(meta_path: str) -> None:
    meta = load(meta_path)
    ev = os.path.dirname(meta_path)
    for item in meta["evidence"]:
        name = item["name"]
        path = os.path.join(ev, name)
        suffix = os.path.splitext(name)[1].lower()
        assert suffix not in BINARY_SUFFIXES, f"binary evidence committed: {name}"

        raw = open(path, "rb").read()
        assert b"\x00" not in raw, f"NUL byte in {name}"
        text = raw.decode("utf-8")

        assert "\x1b[" not in text, f"ANSI escape left in {name}"
        assert "\r" not in text, f"CRLF left in {name}"

        for label, pattern in SECRET_PATTERNS.items():
            assert not pattern.search(text), f"{label} pattern in {name}"

        if suffix in TEXT_SUFFIXES:
            assert item["text"] is True, f"{name} should be marked text"


def test_no_binary_ticket_material_anywhere() -> None:
    offenders = []
    for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, "labs")):
        dirnames[:] = [d for d in dirnames if d not in {"work", "__pycache__"}]
        for name in filenames:
            if os.path.splitext(name)[1].lower() in BINARY_SUFFIXES:
                offenders.append(os.path.relpath(os.path.join(dirpath, name), ROOT))
    assert not offenders, f"ticket material in the repo: {offenders}"


def test_report_summary_matches_metadata() -> None:
    if not os.path.isfile(REPORT):
        pytest.skip("reports/summary.json is produced by the CI run")
    report = load(REPORT)
    labs = {item["lab"]: item for item in report["labs"]}
    metas = {load(path)["lab"]: load(path) for path in META_FILES}
    assert set(labs) <= set(metas), "report references a lab with no evidence"
    for number, meta in metas.items():
        assert labs[number]["status"] == meta["status"]
        assert labs[number]["checks_passed"] == sum(1 for c in meta["checks"] if c["ok"])
    assert report["totals"]["labs"] == len(metas)


def test_manifest_lists_committed_evidence() -> None:
    if not os.path.isfile(MANIFEST):
        pytest.skip("reports/evidence-manifest.json is produced by the CI run")
    manifest = load(MANIFEST)
    assert manifest["files"], "manifest is empty"
    for item in manifest["files"]:
        path = os.path.join(ROOT, item["path"].replace("/", os.sep))
        assert os.path.isfile(path), f"manifest references a missing file: {item['path']}"
        assert os.path.getsize(path) == item["bytes"]


def test_every_non_reference_lab_has_evidence_after_a_run() -> None:
    """On a documentation-only checkout this is skipped; after CI it is the
    coverage assertion: no lab may be silently missing from the portfolio."""
    if not META_FILES:
        pytest.skip("no evidence yet - run the lab in CI")
    covered = {load(path)["lab"] for path in META_FILES}
    expected = {"01", "02", "03", "04", "05", "06", "07", "08", "09", "10"}
    assert covered == expected, f"labs without evidence: {sorted(expected - covered)}"
