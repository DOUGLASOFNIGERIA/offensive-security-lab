"""Offline checks: repository structure, tooling, detection content.

These run without a domain controller and gate every commit in CI:

    python -m pytest -q -m "not lab"
"""

from __future__ import annotations

import glob
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LABS = sorted(glob.glob(os.path.join(ROOT, "labs", "[0-9][0-9]-*")))
SIGMA = sorted(glob.glob(os.path.join(ROOT, "detection", "sigma", "*.yml")))
TOOLS = sorted(glob.glob(os.path.join(ROOT, "tools", "*.py")))

EXPECTED_LABS = [
    "01-recon-and-enumeration",
    "02-username-harvest-and-spray",
    "03-asrep-roasting",
    "04-kerberoasting",
    "05-acl-abuse-password-reset",
    "06-dcsync",
    "07-golden-ticket",
    "08-silver-ticket",
    "09-ticket-analysis-detection",
    "10-adcs-esc-reference",
]


def rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace("\\", "/")


def test_repository_has_required_files() -> None:
    for name in [
        "README.md",
        "ETHICS.md",
        "LICENSE",
        "Makefile",
        "pytest.ini",
        "requirements-dev.txt",
        ".github/workflows/lab.yml",
        "lab/Dockerfile",
        "lab/docker-compose.yml",
        "lab/provision.py",
        "labs/_lib.sh",
        "labs/run-all.sh",
        "detection/README.md",
    ]:
        assert os.path.isfile(os.path.join(ROOT, name)), f"missing {name}"


def test_all_ten_labs_present() -> None:
    found = [os.path.basename(path) for path in LABS]
    assert found == EXPECTED_LABS, f"labs on disk: {found}"


@pytest.mark.parametrize("lab", EXPECTED_LABS)
def test_lab_has_documentation_and_solver(lab: str) -> None:
    base = os.path.join(ROOT, "labs", lab)
    for name in ["README.md", "solve.sh", "detection.md", "remediation.md"]:
        path = os.path.join(base, name)
        assert os.path.isfile(path), f"{lab} is missing {name}"
        assert os.path.getsize(path) > 400, f"{lab}/{name} looks empty"

    solver = os.path.join(base, "solve.sh")
    with open(solver, encoding="utf-8") as fh:
        text = fh.read()
    assert text.startswith("#!/usr/bin/env bash")
    assert "set -uo pipefail" in text
    assert "evidence_init" in text
    assert "finish_lab" in text
    if lab == "10-adcs-esc-reference":
        # The ADCS lab cannot execute against Samba; it ships the Certipy PoC
        # and marks itself as a reference instead.
        assert "LAB_STATUS=reference" in text
        assert "certipy" in text
    else:
        assert "imp " in text or "ad_password_reset.py" in text or "getTGT" in text


def test_shell_scripts_are_syntactically_valid() -> None:
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash not available on this host")
    scripts = glob.glob(os.path.join(ROOT, "**", "*.sh"), recursive=True)
    assert scripts
    for script in scripts:
        result = subprocess.run([bash, "-n", script], capture_output=True, text=True)
        assert result.returncode == 0, f"{rel(script)}: {result.stderr}"


def test_python_tools_compile() -> None:
    assert len(TOOLS) >= 8
    for tool in TOOLS:
        subprocess.run([sys.executable, "-m", "py_compile", tool], check=True)


def test_impacket_tools_are_not_imported_at_module_scope() -> None:
    """The helpers must fail with a clear message, not at import time, when
    impacket is missing (e.g. a docs-only checkout)."""
    for tool in TOOLS:
        with open(tool, encoding="utf-8") as fh:
            source = fh.read()
        if "from impacket" in source:
            assert "try:" in source or "__main__" in source


def test_sigma_rules_are_well_formed() -> None:
    assert len(SIGMA) >= 8
    ids = set()
    for path in SIGMA:
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
        assert isinstance(rule, dict), rel(path)
        for key in ["title", "id", "description", "logsource", "detection"]:
            assert rule.get(key), f"{rel(path)} missing {key}"
        assert rule["id"] not in ids, f"duplicate sigma id in {rel(path)}"
        ids.add(rule["id"])
        detection = rule["detection"]
        assert "condition" in detection, f"{rel(path)} has no condition"
        assert rule.get("level") in {"informational", "low", "medium", "high", "critical"}


def test_detection_readme_lists_every_rule() -> None:
    readme = os.path.join(ROOT, "detection", "README.md")
    with open(readme, encoding="utf-8") as fh:
        text = fh.read()
    for path in SIGMA:
        assert os.path.basename(path) in text, f"{os.path.basename(path)} not documented"


def test_wordlists_are_usable() -> None:
    users = os.path.join(ROOT, "wordlists", "users.txt")
    passwords = os.path.join(ROOT, "wordlists", "lab-passwords.txt")
    with open(users, encoding="utf-8") as fh:
        user_lines = [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    with open(passwords, encoding="utf-8") as fh:
        password_lines = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

    assert len(user_lines) >= 15
    assert len(password_lines) >= 15
    # The lab accounts and their passwords must actually be present.
    for account in ["j.smith", "hd.support", "svc_sql", "svc_backup", "asrep.svc"]:
        assert account in user_lines, f"{account} missing from users.txt"
    for password in ["Spring2026!", "Support2026!", "Asrep!Pass2026"]:
        assert password in password_lines, f"{password} missing from lab-passwords.txt"


def test_provisioning_creates_the_intended_weaknesses() -> None:
    with open(os.path.join(ROOT, "lab", "provision.py"), encoding="utf-8") as fh:
        source = fh.read()

    for account in ["alice.admin", "ceo", "bob.user", "j.smith", "hd.support",
                    "svc_sql", "svc_backup", "asrep.svc"]:
        assert account in source, f"provision.py does not create {account}"
    assert "dsacl" in source and "GA;" in source, "the GenericAll ACE is not provisioned"
    assert "MSSQLSvc/sql01.lab.local:1433" in source
    assert "CIFS/fs01.lab.local" in source
    assert "4194304" in source, "UF_DONT_REQUIRE_PREAUTH not set"


def test_workflow_commits_only_on_success() -> None:
    path = os.path.join(ROOT, ".github", "workflows", "lab.yml")
    with open(path, encoding="utf-8") as fh:
        workflow = yaml.safe_load(fh)

    jobs = workflow["jobs"]
    assert jobs, "workflow has no jobs"
    job = next(iter(jobs.values()))
    assert job["runs-on"] == "ubuntu-latest"
    assert workflow.get("permissions", {}).get("contents") == "write"

    steps = job["steps"]
    names = [step.get("name", "") for step in steps]
    commit = [step for step in steps if "commit" in step.get("name", "").lower()]
    assert commit, "no evidence commit step"
    assert commit[0].get("if") == "success()", "evidence commit is not gated on success"
    assert any("run-all.sh" in step.get("run", "") for step in steps)
    assert any("upload-artifact" in step.get("uses", "") for step in steps)
    assert any("docker compose" in step.get("run", "") for step in steps)
    assert names


def test_gitignore_excludes_ticket_material() -> None:
    with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as fh:
        text = fh.read()
    for pattern in ["*.ccache", "*.kirbi", "*.pfx", "labs/*/work/"]:
        assert pattern in text, f"{pattern} not ignored"


def test_no_binary_evidence_is_committed() -> None:
    forbidden = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ccache", ".kirbi", ".pfx"}
    offenders = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".git", "work", "__pycache__", ".pytest_cache"}]
        for name in filenames:
            if os.path.splitext(name)[1].lower() in forbidden:
                offenders.append(rel(os.path.join(dirpath, name)))
    assert not offenders, f"binary artefacts in the repo: {offenders}"


def test_write_meta_derives_and_enforces_status(tmp_path) -> None:
    spec = importlib.util.spec_from_file_location(
        "write_meta", os.path.join(ROOT, "tools", "write_meta.py"))
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "01-output.txt").write_text("lab output\n", encoding="utf-8")
    (evidence / "checks.tsv").write_text(
        "PASS\tcheck one\tdetail\nFAIL\tcheck two\tdetail\n", encoding="utf-8")

    argv = [
        "write_meta.py",
        "--lab", "99", "--slug", "unit", "--title", "Unit",
        "--status", "pass", "--summary", "unit test",
        "--sections", "1,2", "--evidence-dir", str(evidence),
    ]
    old = sys.argv
    sys.argv = argv
    try:
        rc = module.main()
    finally:
        sys.argv = old

    assert rc == 1, "a failing check must make the tool return non-zero"
    meta = json.loads((evidence / "_meta.json").read_text(encoding="utf-8"))
    assert meta["status"] == "fail", "status was not downgraded from pass"
    assert [c["name"] for c in meta["checks"]] == ["check one", "check two"]
    assert meta["playbook_sections"] == ["1", "2"]
    assert meta["evidence"][0]["name"] == "01-output.txt"
    assert len(meta["evidence"][0]["sha256"]) == 64


def test_lab_readmes_do_not_overclaim() -> None:
    """The ADCS lab is the only one allowed to call itself a reference."""
    for lab in EXPECTED_LABS:
        with open(os.path.join(ROOT, "labs", lab, "README.md"), encoding="utf-8") as fh:
            text = fh.read().lower()
        if lab == "10-adcs-esc-reference":
            assert "reference" in text and "not executed" in text
        else:
            assert "reference lab: not executed" not in text


def test_root_readme_mentions_every_lab() -> None:
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
        text = fh.read()
    for lab in EXPECTED_LABS:
        number = lab[:2]
        assert re.search(rf"lab\s*{number}\b", text, re.IGNORECASE), f"README does not list lab {number}"
    assert "authoris" in text.lower() or "authoriz" in text.lower()
