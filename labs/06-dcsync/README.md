# Lab 06 - DCSync: replicating the domain password database

**Playbook:** section 5 (credential access) - DCSync
**Target:** `LAB.LOCAL` / `dc01.lab.local`
**Starting point:** the `ceo` Domain Admin credential from lab 05
(`Pwn3d!Ceo2026`).

## Objective

Use the Directory Replication Service (DRSUAPI) that domain controllers use to
replicate each other, but speak it as an attacker. `secretsdump -just-dc-ntlm`
asks the DC for every account's NTLM hash over the same RPC interface a
legitimate DC uses. No code runs on the DC, no file is touched, and the
operation is indistinguishable from replication at the protocol level unless
the replication request itself is audited.

The output is the entire credential material of the domain, including:

- `krbtgt` - the key that signs every TGT (lab 07)
- `DC01$` - the machine account key that protects service tickets for the DC
  (lab 08)
- `Administrator` - the built-in RID 500 account

## Why a Domain Admin can do this

`Replicating Directory Changes` and `Replicating Directory Changes All` are
extended rights on the domain naming context. They are granted to Domain
Controllers, Domain Admins and Enterprise Admins by default - which is why any
Domain Admin compromise is equivalent to a full domain compromise. The lab
proves the chain: one misconfigured ACE (lab 05) produced one Domain Admin,
which produced every hash in the directory.

## Walkthrough

1. `secretsdump -just-dc-ntlm` authenticates as `ceo` and requests replication.
2. The raw dump is copied to `evidence/01-dcsync-dump.txt`.
3. `tools/extract_hashes.py` indexes the dump into `02-hashes.json` and
   asserts that `krbtgt`, `Administrator` and `DC01$` are present.
4. The domain SID is recorded in `03-domain-sid.txt`; ticket forgery needs it.

If Samba's default ACL refuses the `ceo` identity, the solver retries with the
built-in Administrator and records which identity succeeded in the evidence.
That is an environment detail, not a change to the technique.

## Run

```bash
make lab
bash labs/06-dcsync/solve.sh
```

## Expected result

| Check | Evidence |
| --- | --- |
| Domain hashes replicated | `01-dcsync-dump.txt` |
| `krbtgt` hash captured | `02-hashes.json` |
| `Administrator` hash captured | `02-hashes.json` |
| `DC01$` hash captured | `02-hashes.json` |
| Full database (>= 8 accounts) | `02-hash-index.txt` |
| Domain SID recorded | `03-domain-sid.txt` |

## Handling the output

The hashes in `evidence/` belong to a disposable lab domain that is destroyed
with `docker compose down -v`. They are published deliberately so the
portfolio is reproducible and verifiable. **Never** run this against a system
you do not own or have written authorisation to test.

## Detection and remediation

- [detection.md](detection.md) - Event ID 4662 with the replication GUIDs, and
  why volume-based alerting misses this.
- [remediation.md](remediation.md) - tiering, `krbtgt` rotation, and
  replication-right auditing.
