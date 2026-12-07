# Lab 04 - Kerberoasting

**Playbook:** section 5 (credential access), section 7 (lateral movement)
**Target:** `LAB.LOCAL`
**Starting point:** `LAB\bob.user:Bob!Pass2026` - an ordinary standard user.

## Objective

Abuse a property of Kerberos that cannot be disabled: **any authenticated user
may request a service ticket for any SPN**, and the ticket is encrypted with the
service account's key. Request tickets for service accounts, take them offline,
and crack the service account passwords.

The lab has two roastable accounts:

| Account | SPN | Password |
| --- | --- | --- |
| `svc_sql` | `MSSQLSvc/sql01.lab.local:1433` | `Summer2026!` |
| `svc_backup` | `CIFS/fs01.lab.local` | `Backup2026!` |

## Walkthrough

1. **Enumerate SPN-bearing accounts as `bob.user`.** This is a normal LDAP
   search; no privilege is required.
2. **Request service tickets** with `GetUserSPNs -request`. The KDC returns one
   TGS per SPN, encrypted with the service account's key.
3. **Crack offline** with hashcat:

   | etype | hashcat mode |
   | --- | --- |
   | RC4 (23) | 13100 |
   | AES128 (17) | 19600 |
   | AES256 (18) | 19700 |

4. Record which passwords were recovered. Like lab 03, cracking is best-effort:
   the hash is the finding, and the evidence keeps it even if no OpenCL device
   is available.

## Run

```bash
make lab
bash labs/04-kerberoasting/solve.sh
```

## Expected result

| Check | Evidence |
| --- | --- |
| SPN accounts enumerated | `01-spn-accounts.txt` |
| Tickets obtained as a standard user | `02-kerberoast-hashes.txt` |
| A service password cracked offline | `03-cracked.txt` |

## Why this matters

A Kerberoastable service account with a crackable password is a direct path
from "any domain user" to "service account". Those accounts often have more
access than the user who cracked them: `svc_backup` is in *Backup Team*, and
`svc_sql` is in *SQL Admins*. In a real domain, service accounts frequently have
local admin on the servers they support, or Domain Admin for legacy reasons.

The lab deliberately gives each service account a seasonal password and no
managed-password rotation. The fix is not to remove the SPN (the service needs
it) but to make the key uncrackable and to limit what the account can do.

## Detection and remediation

- [detection.md](detection.md) - 4769 with RC4, unusual ticket volume, and the
  `ServiceName` field.
- [remediation.md](remediation.md) - gMSA, 25+ character service passwords,
  AES-only, and SPN hygiene.
