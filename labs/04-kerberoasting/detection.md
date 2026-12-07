# Detection - Kerberoasting

## The event

Every service ticket request produces **Event 4769** ("A Kerberos service
ticket was requested"). Kerberoasting is characterised by:

| Field | Suspicious value |
| --- | --- |
| `TicketEncryptionType` | `0x17` (RC4) on a domain that supports AES |
| `ServiceName` | a user account's SPN, not a machine account |
| `TicketOptions` | `0x40810000` (renewable, forwardable, no proxy) |
| `IpAddress` | a workstation, not the service host |
| volume | many distinct SPNs from one principal in a short window |

A single 4769 for `MSSQLSvc/sql01` from `bob.user`'s workstation is the exact
lab event. In production the useful rule is **RC4 + user-account SPN + unusual
requester**.

```kusto
SecurityEvent
| where EventID == 4769
| where TicketEncryptionType == "0x17"
| where ServiceName !endswith "$"
| summarize spns=dcount(ServiceName) by TargetUserName, IpAddress, bin(TimeGenerated, 10m)
| where spns >= 3
```

## RC4 is the signal

Windows requests AES by default when the service account supports it. RC4 means
either an old service or an attacker asking for the weakest etype on purpose
(which is what `GetUserSPNs` does by default when it can). On a modern domain,
alert on RC4 service tickets for accounts that normally use AES.

## What the attacker gets

The TGS is encrypted with the service account's key, so cracking is offline and
does not touch the DC again. There is no second event to catch. The detection
must happen at request time.

## Detection gaps

- AES-only Kerberoasting is possible (`-aes`), and AES tickets are far more
  expensive to crack but not impossible for weak passwords. The RC4 rule will
  not fire.
- Samba does not emit 4769; the lab records the captured TGS hashes, which is
  the attacker's artifact. `detection/sigma/kerberoasting_rc4.yml` is the
  Windows equivalent.

## Correlate

- 4769 for a service account followed by a 4624 for that account from a host
  the service does not run on.
- A 4769 burst from one user followed by LDAP queries against the same SPNs
  (the enumeration step).
