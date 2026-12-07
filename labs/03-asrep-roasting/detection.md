# Detection - AS-REP roasting

## The event

A Windows DC logs **Event 4768** ("A Kerberos authentication ticket (TGT) was
requested") for every AS-REQ. The field that matters is `PreAuthType`:

| PreAuthType | Meaning |
| --- | --- |
| `0` | **no pre-authentication** - the account is roastable |
| `2` | encrypted timestamp (normal password logon) |
| `15` | PKINIT / certificate logon |

A 4768 with `PreAuthType = 0` and `Status = 0x0` is a successful AS-REP issued
without proof of identity. That is the detection, and it is unambiguous.

```kusto
SecurityEvent
| where EventID == 4768
| where PreAuthType == "0"
| project TimeGenerated, TargetUserName, IpAddress, TicketEncryptionType
```

## Encryption type

RC4 (`0x17`) AS-REPs are the easiest to crack and are over-represented in
roasting. On a modern domain, an RC4 AS-REP for an account that normally uses
AES is a downgrade indicator.

## Volume

One 4768 with `PreAuthType = 0` is a finding by itself. A burst of them from
one source is an attacker enumerating roastable accounts:

```kusto
SecurityEvent
| where EventID == 4768 and PreAuthType == "0"
| summarize accounts=dcount(TargetUserName) by IpAddress, bin(TimeGenerated, 5m)
| where accounts >= 3
```

## Detection gaps

- The DC cannot distinguish a legitimate legacy client (which also sends no
  pre-auth) from an attacker. The control is to eliminate the flag, not to
  alert endlessly on legitimate legacy usage.
- Samba does not emit 4768. The lab records the AS-REP from the client side
  (the hash itself), which is the attacker's view. The Sigma rule in
  `detection/sigma/asrep_roasting.yml` is the Windows production equivalent.

## Correlate with the crack

There is no event when the hash is cracked offline, and no event when the
recovered password is first used if the attacker is careful. Correlate the 4768
with any later 4624/4776 for the same account from a new host; the gap between
"AS-REP issued" and "account logs on from an unusual source" is the incident.
