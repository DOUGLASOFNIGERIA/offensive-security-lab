# Detection - Username harvesting and password spray

## Username enumeration

Each AS-REQ that fails produces a Kerberos error, and on a Windows DC an
**Event 4768** with a `Status` field:

| Status | Meaning |
| --- | --- |
| `0x6` | `KDC_ERR_C_PRINCIPAL_UNKNOWN` - no such account |
| `0x12` | `KDC_ERR_CLIENT_REVOKED` |
| `0x17` | `KDC_ERR_PREAUTH_FAILED` |

A burst of `0x6` errors from one source is enumeration. The lab's wordlist has
25 names, 9 of which exist; a real attacker would use thousands.

```kusto
SecurityEvent
| where EventID == 4768
| where Status in ("0x6", "0x17")
| summarize failures=count(), accounts=dcount(TargetUserName)
    by IpAddress, bin(TimeGenerated, 10m)
| where accounts > 10
```

## Password spray

The classical pattern is **many accounts, few passwords, one attempt each** -
deliberately shaped to stay under lockout thresholds. On Windows:

| Event | Meaning |
| --- | --- |
| 4625 | failed logon (one per wrong password) |
| 4771 | Kerberos pre-auth failed |
| 4624 | successful logon - the one that matters |
| 4740 | account locked out (the attacker failed to stay under the threshold) |

Alert on **breadth**, not depth: one source failing against N distinct accounts
within a short window. Then join to a success:

```kusto
let spray = SecurityEvent
  | where EventID == 4771
  | summarize targets=dcount(TargetUserName) by IpAddress, bin(TimeGenerated, 15m)
  | where targets >= 5;
SecurityEvent
| where EventID == 4624 and LogonType in (3, 10)
| join kind=inner spray on IpAddress
| project TimeGenerated, IpAddress, TargetUserName
```

## Signals specific to this lab

- `j.smith` and `hd.support` both accept a password from a 3-item seasonal list.
  A SIEM rule for **successful logon after a spray** is the detection that
  matters; the failures alone are noise.
- The spray uses SMB (port 445). A host that never authenticates over SMB
  suddenly doing so against a DC is itself anomalous.

## Detection gaps

- Three attempts against 9 accounts is below most volume thresholds. The lab is
  intentionally quiet; production sprays are larger and therefore easier.
- If the attacker uses a single password against one account (password reuse),
  there is no breadth signal at all - only the success is visible.
- Samba does not emit 4768/4771; the lab records the KDC error codes from the
  client side (which is what the attacker sees).
