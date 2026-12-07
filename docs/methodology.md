# Methodology

How the lab is built, how an attack is proven, and what "pass" means here.

## 1. Build a domain worth attacking

`lab/provision.py` runs inside the DC container after `samba-tool domain
provision`. It creates a small but realistic directory:

| Object | Purpose |
| --- | --- |
| `alice.admin`, `bob.user`, `j.smith` | ordinary staff accounts |
| `ceo` | member of `Domain Admins`, the tier-0 prize |
| `Helpdesk` group, `hd.support` | delegated group with `GenericAll` over `ceo` |
| `svc_sql` | service account with SPN `MSSQLSvc/sql01.lab.local:1433` (kerberoastable) |
| `svc_backup` | service account with SPN `CIFS/fs01.lab.local` |
| `asrep.svc` | `userAccountControl` includes `4194304` (`UF_DONT_REQUIRE_PREAUTH`) |

The weaknesses are intentional and documented in `/var/lib/samba/lab-manifest.txt`
inside the container, which lab 01 copies out as evidence. A lab whose
vulnerabilities are not written down is a lab you cannot trust.

## 2. Execute the technique with the real tool

Each solver follows the same shape:

```bash
source ../_lib.sh
LAB_ID="04"; LAB_SLUG="kerberoasting"; LAB_TITLE="Kerberoasting"
LAB_SECTIONS="4"
evidence_init "$HERE/evidence"
require_lab

{ banner "4.1 Request RC4 service tickets"; imp GetUserSPNs ... ; } \
  2>&1 | tee "$EVIDENCE/01-spn-request.txt"

if grep -q '^\$krb5tgs\$23\$' "$EVIDENCE/01-spn-request.txt"; then
  check_pass "RC4 TGS returned for svc_sql" "hash captured for offline cracking"
else
  check_fail "RC4 TGS returned for svc_sql" "no RC4 ticket in the output"
fi

finish_lab "Kerberoasted svc_sql and cracked the service password offline."
```

Three rules make this trustworthy:

* **The raw output is kept.** `tee` writes exactly what the tool printed; the
  check reads that file, not a re-typed value.
* **Checks assert the security property**, not the presence of a banner. "An
  RC4 TGS was returned" is a property; "the command ran" is not.
* **A failed check is allowed to fail.** `check_fail` records the miss, the lab
  becomes `fail`, CI does not commit, and the artifact still contains the
  output needed to debug it.

## 3. Record structured metadata

`tools/write_meta.py` turns `checks.tsv` plus the evidence directory into
`_meta.json`:

```json
{
  "lab": "04",
  "slug": "kerberoasting",
  "status": "pass",
  "checks": [{"status": "PASS", "ok": true, "name": "...", "detail": "..."}],
  "evidence": [{"name": "01-spn-request.txt", "bytes": 4312, "sha256": "..."}],
  "evidence_bytes": 4312
}
```

`status` is derived from the checks, and a lab that asks for `pass` while a
check failed is downgraded to `fail` before the file is written. The tool then
exits non-zero, which fails the pipeline.

## 4. Normalise, re-hash, aggregate

Order matters and is enforced by `labs/run-all.sh`:

1. `tools/sanitize.py` strips ANSI escapes, CRLF and machine-specific paths.
2. `tools/refresh_meta.py` recomputes every hash **after** sanitisation, so the
   committed hash matches the committed bytes.
3. `tools/build_report.py` writes `reports/lab-report.md`,
   `reports/summary.json` and `reports/evidence-manifest.json`.
4. `tools/update_readme.py` refreshes the status block on the front page.

## 5. Verify before publishing

`tests/test_evidence.py` runs against the committed tree and asserts:

* metadata lists exactly the files on disk, with matching sizes and sha256,
* `pass` implies zero failed checks and `fail` implies at least one,
* a `reference` lab has no execution checks,
* no binary ticket material anywhere under `labs/`,
* no NUL bytes, ANSI escapes, CRLF, or secret-shaped strings in evidence,
* the report totals agree with the per-lab metadata,
* every one of the ten labs has evidence once a run has happened.

## Severity, honestly

The lab does not pretend every step is critical. It grades each technique by
what it gives an attacker:

| Technique | What it yields | Typical severity |
| --- | --- | --- |
| Recon / enumeration | attack surface, no access | Low / informational |
| Username harvest | valid account names | Low |
| Password spray | one valid credential | Medium - High |
| AS-REP roast | offline-crackable hash | Medium - High |
| Kerberoast | offline-crackable service hash | High if the service is privileged |
| ACL abuse | authenticated password reset of a privileged account | High - Critical |
| DCSync | every hash in the domain, including `krbtgt` | Critical |
| Golden ticket | domain-wide persistence | Critical |
| Silver ticket | service impersonation, no DC contact | High - Critical |
| ADCS ESC1/ESC8 | Domain Admin certificate | Critical |

The chain matters more than any single row: recon -> user -> spray -> ACL ->
reset -> DCSync -> golden ticket is a complete domain compromise assembled from
individually "medium" findings.
