# Lab 03 - AS-REP roasting

**Playbook:** section 5 (credential access)
**Target:** `LAB.LOCAL`
**Starting point:** none. AS-REP roasting needs no credentials.

## Objective

Find accounts with Kerberos pre-authentication disabled, request an AS-REP for
them, and crack the encrypted part offline. The account in this lab is
`asrep.svc`, a legacy service account whose `userAccountControl` has
`UF_DONT_REQUIRE_PREAUTH` set.

## Why it works

Normally the KDC requires the client to prove knowledge of the password before
it returns a TGT (pre-authentication). When that flag is cleared, anyone can ask
for the AS-REP, and the reply contains data encrypted with the account's key.
That ciphertext is returned to the requester - offline cracking is then only a
matter of password strength.

```text
[no credentials] --AS-REQ--> KDC
[no credentials] <--AS-REP--- encrypted with asrep.svc's key
[offline] hashcat -m 18200        -> Asrep!Pass2026
```

## Walkthrough

1. **Enumerate** all accounts from the wordlist with `GetNPUsers -no-pass`.
   The tool reports which accounts return an AS-REP instead of
   `KDC_ERR_PREAUTH_REQUIRED`.
2. **Capture** the hashes in hashcat format (`$krb5asrep$23$...`).
3. **Detect the etype** and crack offline:

   | etype | hashcat mode |
   | --- | --- |
   | RC4 (23) | 18200 |
   | AES128 (17) | 19800 |
   | AES256 (18) | 19900 |

4. **Validate** the recovered password over SMB.
5. If `hashcat`/OpenCL is unavailable, the solver keeps the hash in the
   evidence and records the exact command - the hash is the finding; cracking
   is a matter of compute.

## Run

```bash
make lab
bash labs/03-asrep-roasting/solve.sh
```

## Expected result

| Check | Evidence |
| --- | --- |
| AS-REP returned without authentication | `01-request.txt`, `01-asrep-hashes.txt` |
| `asrep.svc` is roastable | hash file contains the account |
| Hash cracked offline | `02-cracked.txt` |
| Recovered credential authenticates | `03-credential-validation.txt` |

## The lab's deliberate weakness

`lab/provision.py` sets `userAccountControl = 4260352`
(`NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD | DONT_REQUIRE_PREAUTH`) on
`asrep.svc`, and gives it `Asrep!Pass2026` - in `wordlists/lab-passwords.txt`.
Both are intentional. The account also has no privileges, which is realistic:
AS-REP roasting is usually the first credential, not the last.

## Detection and remediation

- [detection.md](detection.md) - Event 4768 with `PreAuthType = 0`, and why the
  absence of pre-auth is itself the alert.
- [remediation.md](remediation.md) - re-enable pre-auth, rotate, and hunt for
  the flag across the domain.
