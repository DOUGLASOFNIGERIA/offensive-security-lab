# Lab 08 - Silver ticket: forging a CIFS service ticket

**Playbook:** section 5 (credential access), section 8 (persistence)
**Target:** `LAB.LOCAL` / `dc01.lab.local`
**Starting point:** the `DC01$` machine account NT hash from lab 06

## Objective

A silver ticket is a service ticket forged with the key of the account that runs
a service. The KDC is not involved at all. The service decrypts the ticket with
its own key, trusts the PAC inside it, and grants the forged identity's groups.

This lab forges a ticket for `cifs/dc01.lab.local` using the DC's machine account
hash, then authenticates to SMB as `Administrator` with Domain Admin groups. The
contrast with lab 07 is the point:

| | Golden ticket | Silver ticket |
| --- | --- | --- |
| Key | `krbtgt` | service/machine account |
| Scope | whole domain | one service on one host |
| KDC involved | yes, to exchange the TGT | never |
| Survives `krbtgt` rotation | no | yes, until the service key rotates |
| Detection | 4769 without 4768 | no Kerberos event at all on the DC |

Because the DC's `smbd` validates the ticket with its own machine key and only
trusts the PAC, the ticket is accepted even though the KDC never issued it.

## Walkthrough

1. **Forge** with `ticketer -spn cifs/dc01.lab.local -nthash <DC01$ hash>`.
   The resulting cache contains exactly one credential and no TGT.
2. **Inspect** with `tools/parse_ccache.py`: server `cifs/dc01.lab.local`,
   client `Administrator@LAB.LOCAL`, lifetime 87600 hours.
3. **Use it** with `smbclient -k -no-pass` to list shares and enumerate SYSVOL.

## Run

```bash
make lab
bash labs/08-silver-ticket/solve.sh
```

## Expected result

| Check | Evidence |
| --- | --- |
| Cache written from the machine hash | `01-forge.txt` |
| Server principal is `cifs/dc01.lab.local` | `02-silver-ticket.txt` |
| No TGT in the cache | `02-silver-ticket.txt` |
| Presentation behaviour recorded | `03-smb-access.txt` |

### A note on DCs and PAC validation

The lab DC is also the file server. Because a DC holds the `krbtgt` key it can
verify the KDC signature inside the PAC, so it may reject a ticket that was
forged with only the machine key. The solver records whichever happened: a
successful SYSVOL listing, or a clean PAC-validation rejection that explains
why. Against a member server - the normal silver-ticket target - the service
holds only its own key and accepts the forged PAC.

## Why a machine account matters

A DC machine account is a Tier-0 credential. Its password is long and random,
but it is stored in the same `sam.ldb`/NTDS as every other hash, so DCSync (lab
06) hands it over. In real intrusions silver tickets are often built from
service account hashes obtained by Kerberoasting - which is why service account
passwords should be long, rotated, and never reused across services.

## Detection and remediation

- [detection.md](detection.md) - why the DC logs nothing, and the endpoint-side
  signals that remain.
- [remediation.md](remediation.md) - machine account rotation, gMSA, and
  service isolation.
