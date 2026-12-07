# Detection - Ticket forensics

## The detection model

Kerberos ticket abuse is a *credential* problem, not a *network* problem. There
is no exploit to signature; there is a legitimate protocol used with stolen key
material. Detection therefore rests on three layers:

1. **Event correlation** - does the ticket usage line up with an issuance?
2. **Structural anomaly** - does the cache/ticket look like something a KDC
   would issue?
3. **Behavioural anomaly** - is this identity, host and service combination
   normal?

This lab implements layer 2 and explains how to build layers 1 and 3.

## Layer 1 - event correlation

| Pattern | Rule |
| --- | --- |
| 4769 with no preceding 4768 for the same user/host | golden ticket |
| 4769 where `ServiceName` is not `krbtgt` but `IpAddress` is not a DC | unusual |
| 4768 with `PreAuthType = 0` | AS-REP roasting (lab 03) |
| 4769 with `TicketEncryptionType = 0x17` and a modern client | RC4 downgrade / Kerberoasting (lab 04) |
| 4662 with replication GUIDs | DCSync (lab 06) |
| 4724 by a non-Tier-0 subject | ACL password reset (lab 05) |

The 4769-without-4768 join is the highest-value rule. Implement it as a
streaming correlation with a 10-minute window per `TargetUserName`; a golden
ticket's first use after issuance produces a service ticket with no matching
TGT request.

## Layer 2 - structural anomaly

The lab's `04-comparison.md` is a worked example:

- **Lifetime.** 87600 hours is not a policy any organisation sets. A real TGT
  is measured in hours.
- **TGT presence.** A cache with a single service ticket and no TGT is either a
  silver ticket or a deliberately scoped cache; both are worth review.
- **Encryption type.** RC4 for a service that supports AES is a downgrade
  indicator, though older environments still use RC4 legitimately.

EDR products that collect `KRB5CCNAME` files (rare) can apply these checks
directly. Most environments cannot, which is why layer 1 matters more.

## Layer 3 - behavioural anomaly

Baseline, then alert on deviation:

- Users who never log on to file servers suddenly reading SYSVOL.
- `Administrator` authenticating from a workstation IP.
- A service account authenticating to a host it has never touched.
- Kerberos logons outside business hours or from new ASNs.

## Sigma rules shipped

See `detection/sigma/`:

- `golden_ticket_anomaly.yml`
- `silver_ticket_anomaly.yml`
- `kerberoasting_rc4.yml`
- `asrep_roasting.yml`
- `dcsync_replication.yml`
- `password_reset_out_of_band.yml`

## Detection gaps

Samba does not emit Windows Security events, so the lab's evidence is
structural. The rules are written for Windows event logs and should be tested
against a Windows DC before production deployment. Field names for Kerberos
events differ between Windows versions (`ServiceName` vs `ServicePrincipalName`,
`TicketEncryptionType` as `0x17` vs `23`), so validate the parser mapping in
your SIEM.
