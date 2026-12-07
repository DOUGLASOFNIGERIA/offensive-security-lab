# Lab 01 - Reconnaissance and unauthenticated enumeration

**Playbook:** section 2 (recon), section 4 (AD enumeration)
**Target:** `LAB.LOCAL` / `dc01.lab.local` (disposable Samba AD DC)
**Starting point:** none. No credentials are used anywhere in this lab.

## Objective

Map an Active Directory attack surface the way an external or unauthenticated
insider would: discover the DC's services, read AD's DNS service records, query
the LDAP RootDSE, test anonymous bind, and check SMB null sessions.

None of these steps is an exploit. Together they answer the questions that
drive every later lab: which host is the DC, which domain is it serving, which
services are exposed, and how much does the directory tell an anonymous client?

## Walkthrough

| Step | Tool | What it proves |
| --- | --- | --- |
| 1.1 | `nmap` | 88/389/445/464/636/3268 exposed - the full AD DC profile |
| 1.2 | `dig` | `_ldap`, `_kerberos`, `_gc` SRV records name the DC |
| 1.3 | `ldapsearch` | RootDSE discloses `defaultNamingContext` without a bind |
| 1.4 | `ldapsearch` | anonymous read of the domain root allowed or denied |
| 1.5 | `smbclient -N` | null session share enumeration |
| 1.6 | `rpcdump` | the endpoint mapper lists DRSUAPI/SAMR/LSARPC without credentials |
| 1.7 | `docker cp` | the provisioning manifest (lab documentation) |

The DNS step is important: `_kerberos._tcp.LAB.LOCAL` returning
`dc01.lab.local:88` is how a client with no prior knowledge finds the KDC. It is
the AD equivalent of a service banner.

## Run

```bash
make lab
bash labs/01-recon-and-enumeration/solve.sh
```

## Expected result

| Check | Evidence |
| --- | --- |
| Kerberos and SMB reachable | `01-portscan.txt` |
| AD DNS publishes SRV records | `02-dns-srv.txt` |
| RootDSE discloses the naming context | `03-rootdse.txt` |
| Anonymous bind behaviour recorded | `04-anonymous-bind.txt` |
| Null session behaviour recorded | `05-smb-null-session.txt` |
| RPC endpoint mapper enumerated | `06-rpc-endpoints.txt` |
| Lab manifest captured | `07-lab-manifest.txt` |

## The lab's deliberate exposures

Samba, like Windows, is permissive by default in a few places. The lab keeps
them on so later labs have a starting point:

- anonymous LDAP read of the RootDSE (normal and required by many clients),
- SMB null session returning the share list (hardening opportunity),
- AD DNS answering service-discovery queries (by design).

## Detection and remediation

- [detection.md](detection.md) - what reconnaissance looks like in DNS, LDAP and
  SMB logs.
- [remediation.md](remediation.md) - anonymous bind, null sessions, LDAP
  signing, and attack-surface reduction.
