#!/usr/bin/env python3
"""Populate LAB.LOCAL with the deliberately vulnerable objects used by the labs.

Design goals
------------
* Every object maps to a real attack primitive from the playbook.
* Weaknesses are realistic: service accounts with SPNs, a helpdesk group with
  GenericAll over a Tier-0 user, an account without Kerberos pre-auth.
* Nothing here is reachable from outside the lab network.

Runs inside the container, before `samba` starts, against sam.ldb.
"""

import subprocess
import sys
import traceback

REALM = "LAB.LOCAL"
DOMAIN = "LAB"
BASE = "DC=lab,DC=local"
SAM_DB = "/var/lib/samba/private/sam.ldb"

# username, password, description, groups
USERS = [
    ("alice.admin", "Adm1n!Pass2026", "Tier 0 administrator", ["Domain Admins"]),
    ("ceo",         "Ceo!Pass2026",   "Chief executive (Tier 0)", ["Domain Admins"]),
    ("bob.user",    "Bob!Pass2026",   "Standard user", []),
    ("j.smith",     "Spring2026!",    "Finance analyst (weak password)", []),
    ("hd.support",  "Support2026!",   "Helpdesk technician", ["Helpdesk"]),
    ("svc_sql",     "Summer2026!",    "SQL service account", ["SQL Admins"]),
    ("svc_backup",  "Backup2026!",    "Backup service account", ["Backup Team"]),
    ("asrep.svc",   "Asrep!Pass2026", "Legacy service, pre-auth disabled", []),
]

GROUPS = [
    ("Helpdesk", "Helpdesk technicians"),
    ("SQL Admins", "SQL administration"),
    ("Backup Team", "Backup operations"),
]

# account -> SPN
SPNS = [
    ("svc_sql", "MSSQLSvc/sql01.lab.local:1433"),
    ("svc_backup", "CIFS/fs01.lab.local"),
]

# UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWORD | UF_DONT_REQUIRE_PREAUTH
ASREP_UAC = 512 + 65536 + 4194304  # 4260352


def run(cmd: list[str] | str, check: bool = True, stdin: str | None = None):
    printable = cmd if isinstance(cmd, str) else " ".join(cmd)
    print(f"$ {printable}")
    p = subprocess.run(cmd, shell=isinstance(cmd, str), input=stdin,
                       capture_output=True, text=True)
    for line in (p.stdout or "").splitlines():
        print(f"  {line}")
    if p.returncode != 0:
        for line in (p.stderr or "").splitlines():
            print(f"  ! {line}", file=sys.stderr)
        if check:
            raise SystemExit(f"command failed ({p.returncode}): {printable}")
    return p


def sid_of(sam_account: str) -> str:
    """Resolve an account/group SID from the local sam.ldb.

    ldbsearch renders objectSid as a binary blob, so use the Samba Python
    bindings (python3-samba is in the image) to get the canonical S-1-5-21-...
    string that SDDL expects.
    """
    import ldb
    from samba.auth import system_session
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack
    from samba.param import LoadParm
    from samba.samdb import SamDB

    lp = LoadParm()
    lp.load_default()
    samdb = SamDB(url=SAM_DB, lp=lp, session_info=system_session())
    res = samdb.search(base=BASE, expression=f"(sAMAccountName={sam_account})",
                       scope=ldb.SCOPE_SUBTREE, attrs=["objectSid"])
    if len(res) != 1:
        raise SystemExit(f"cannot resolve objectSid for {sam_account}")
    return str(ndr_unpack(security.dom_sid, res[0]["objectSid"][0]))


def provision_groups() -> None:
    for name, desc in GROUPS:
        run(["samba-tool", "group", "add", name, f"--description={desc}"])


def provision_users() -> None:
    for name, pw, desc, groups in USERS:
        run(["samba-tool", "user", "create", name, pw, f"--description={desc}"])
        for group in groups:
            run(["samba-tool", "group", "addmembers", group, name])


def provision_spns() -> None:
    for account, spn in SPNS:
        run(["samba-tool", "spn", "add", spn, account])


def disable_preauth() -> None:
    """AS-REP roastable account: clear the Kerberos pre-authentication flag."""
    dn = f"CN=asrep.svc,CN=Users,{BASE}"
    ldif = (
        f"dn: {dn}\n"
        "changetype: modify\n"
        "replace: userAccountControl\n"
        f"userAccountControl: {ASREP_UAC}\n"
    )
    run(["ldbmodify", "-H", SAM_DB], stdin=ldif)


def grant_helpdesk_generic_all() -> None:
    """The core misconfiguration: Helpdesk has GenericAll over the CEO account.

    This is the ACL edge the escalation lab traverses (reset the CEO password
    and inherit Tier 0), and the reason ACL review is a Tier-0 control.
    """
    target_dn = f"CN=ceo,CN=Users,{BASE}"
    helpdesk_dn = f"CN=Helpdesk,CN=Users,{BASE}"
    helpdesk_sid = sid_of("Helpdesk")
    print(f"[*] Helpdesk SID: {helpdesk_sid}")
    run(["samba-tool", "dsacl", "set",
         f"--objectdn={target_dn}",
         f"--trusteedn={helpdesk_dn}",
         f"--sddl=(A;;GA;;;{helpdesk_sid})"])


def harden_password_policy() -> None:
    """A realistic policy: weak enough for a lab, loud enough to detect."""
    run(["samba-tool", "domain", "passwordsettings", "set",
         "--account-lockout-threshold=5",
         "--account-lockout-duration=15",
         "--reset-account-lockout-after=15",
         "--min-pwd-length=8",
         "--complexity=on"])


def write_manifest() -> None:
    lines = ["LAB.LOCAL synthetic domain - deliberately vulnerable", ""]
    for name, _, desc, groups in USERS:
        lines.append(f"user {name:<12} {desc:<38} groups={','.join(groups) or '-'}")
    for account, spn in SPNS:
        lines.append(f"spn  {account:<12} {spn}")
    lines.append("acl  Helpdesk -> GenericAll -> ceo")
    lines.append("kerb asrep.svc pre-authentication disabled")
    with open("/var/lib/samba/lab-manifest.txt", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))


def main() -> None:
    provision_groups()
    provision_users()
    provision_spns()
    disable_preauth()
    harden_password_policy()
    try:
        grant_helpdesk_generic_all()
    except Exception:  # noqa: BLE001 - fail loudly, the lab depends on this edge
        traceback.print_exc()
        raise SystemExit("failed to grant Helpdesk GenericAll on ceo")
    write_manifest()
    print("\n[+] Lab objects ready")


if __name__ == "__main__":
    main()
