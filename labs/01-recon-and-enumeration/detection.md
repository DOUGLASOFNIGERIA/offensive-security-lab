# Detection - Reconnaissance and unauthenticated enumeration

## What the lab generates

| Activity | Log source |
| --- | --- |
| `nmap -sV` port scan | firewall / IDS, `nmap` connection pattern |
| DNS SRV queries for `_ldap._tcp`, `_kerberos._tcp` | DNS server query log |
| LDAP RootDSE read | LDAP diagnostic log / `samba` log at level 3 |
| Anonymous bind to `DC=lab,DC=local` | LDAP log, 2889/2887 on Windows |
| SMB null session (`smbclient -N -L`) | SMB audit, 4624 type 3 with ANONYMOUS LOGON |

## Signals worth alerting on

1. **SRV enumeration from an unusual source.** A workstation that queries
   `_kerberos._tcp` for a domain it does not belong to is doing discovery, not
   logging in.
2. **Anonymous LDAP bind.** On Windows this is Event 2889 (*an insecure LDAP
   bind was performed*) and is worth alerting on in most enterprises. In this
   lab the bind is expected; in production it should not happen.
3. **SMB null session.** `4624` with `TargetUserName = ANONYMOUS LOGON` and
   `LogonType = 3`, or a `smbclient -N` connection to IPC$.
4. **Port scan fingerprint.** A single source touching 53/88/389/445/464 within
   seconds is a scanner, not a user.

## Query example

```kusto
SecurityEvent
| where EventID in (4624, 2889)
| where Account =~ "ANONYMOUS LOGON" or EventID == 2889
| summarize count() by IpAddress, bin(TimeGenerated, 5m)
| where count_ > 3
```

## Why this matters for the later labs

Recon is not scored as a vulnerability - it is scored as *the map that makes the
rest possible*. If an attacker cannot find the KDC, they cannot AS-REP roast
(lab 03); if they cannot enumerate usernames, they cannot spray (lab 02). The
defensive equivalent is to reduce what an unauthenticated client can learn.

## Detection gaps in this lab

Samba's default logging does not record every anonymous LDAP read, and the lab
DC is on localhost, so there is no network sensor. The evidence records the
*responses* the services gave, which is exactly what an attacker would collect.
