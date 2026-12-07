# Lab 02 - Kerberos username harvesting and seasonal-password spray

**Playbook:** section 3 (initial access), section 4 (enumeration)
**Target:** `LAB.LOCAL` / `dc01.lab.local`
**Starting point:** none. The lab starts unauthenticated.

## Objective

Turn a wordlist of plausible usernames into a confirmed account list using the
Kerberos error oracle, then test one small set of seasonal passwords across
those accounts without triggering the lockout policy.

This is the classic pre-authentication phase of an AD intrusion. It is loud in
the logs but cheap, and it produces the first domain credential.

## The oracle

An AS-REQ for a username returns a different error depending on whether the
account exists:

| KDC error | Meaning |
| --- | --- |
| `KDC_ERR_C_PRINCIPAL_UNKNOWN` (6) | account does not exist |
| `KDC_ERR_PREAUTH_REQUIRED` (25) | account exists |
| `KDC_ERR_PREAUTH_FAILED` (24) | account exists, credential wrong |
| AS-REP returned | account exists **and** pre-auth is disabled (lab 03) |

No password is guessed in the enumeration step. `nmap --script krb5-enum-users`
does it first; `tools/kerb_userenum.py` reproduces the same logic with Impacket so
the valid-user list is deterministic regardless of nmap's output format.

## The spray

Three passwords, one attempt each, across the confirmed accounts:

```text
Spring2026!  Support2026!  Winter2026!
```

The lab policy is **5 attempts / 15 minutes**, so three attempts cannot lock an
account. The spray succeeds against two accounts:

- `j.smith` - the finance analyst with a seasonal password (`Spring2026!`)
- `hd.support` - the helpdesk technician (`Support2026!`), used in lab 05

## Run

```bash
make lab
bash labs/02-username-harvest-and-spray/solve.sh
```

## Expected result

| Check | Evidence |
| --- | --- |
| Accounts enumerated without credentials | `02-valid-users.txt` |
| nmap and Impacket agree | `01-nmap-userenum.txt`, `02-impacket-userenum.txt` |
| `j.smith` password recovered | `03-spray.txt` |
| `hd.support` password recovered | `03-spray.txt` |
| Both credentials authenticate | `04-credential-validation.txt` |

## Why this still works

- Password complexity rules accept `Spring2026!`; length is the missing control.
- Lockout policies are often set high enough to allow a slow spray.
- Helpdesk accounts are frequently shared, old, and exempt from rotation.

The lab uses only three attempts to stay unambiguously below the threshold, but
the evidence shows the whole chain: enumeration -> spray -> validated credential
-> domain identity.

## Detection and remediation

- [detection.md](detection.md) - 4768 error-code patterns, 4625, spray shape.
- [remediation.md](remediation.md) - banned password lists, lockout tuning, MFA,
  and helpdesk account hygiene.
