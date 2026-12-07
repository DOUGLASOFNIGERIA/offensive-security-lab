# Detection - ACL abuse and out-of-band password resets

## What the attack looks like on the wire

The attacker never authenticates to the target. They bind to LDAP as
`hd.support` and issue a single `ModifyRequest`:

```text
DN: CN=ceo,CN=Users,DC=lab,DC=local
operation: replace
attribute: unicodePwd
value: "<UTF-16LE quoted new password>"
```

On this lab DC (Samba) the write is logged by Samba's audit subsystem, not by
Windows Security events. On a Windows DC the same operation produces:

| Event | Meaning |
| --- | --- |
| 4724 | An attempt was made to reset an account's password |
| 4738 | A user account was changed (often follows 4724) |
| 4624 (type 3) | Network logon used by the LDAP client |
| 4662 | Directory service access, if SACL auditing is enabled on the object |

## Sigma rule

`detection/sigma/password_reset_out_of_band.yml` alerts when 4724 is raised by a
subject that is not in a Tier-0 group, which is the behavioural signature of
this lab:

```text
TargetUserName = ceo
SubjectUserName = hd.support
SubjectUserSid not in (Domain Admins, Enterprise Admins, Administrators)
```

Two higher-fidelity additions:

1. **SACL on Tier-0 objects.** Enabling *Write all properties* auditing on
   admin-count objects turns the LDAP write itself into an event (4662 with the
   `User-Force-Change-Password` GUID `00299570-246d-11d0-a768-00aa006e0529`).
2. **Correlation with the ACL.** A 4724 where the subject appears as a trustee
   in the target's DACL, but is not a delegated helpdesk role for that object,
   is almost never benign.

## Query examples

Microsoft Sentinel / Defender XDR:

```kusto
SecurityEvent
| where EventID == 4724
| where TargetUserName in~ ("ceo", "administrator")
| where SubjectUserName !in~ ("administrator", "svc_tier0_mgmt")
| project TimeGenerated, SubjectUserName, TargetUserName, IpAddress
```

Sigma (see `detection/sigma/` for the deployable rule):

```yaml
detection:
  selection:
    event.code: "4724"
  filter_tier0:
    user.name|endswith: "$"
  condition: selection and not filter_tier0
```

## Detection gaps in this lab

- Samba does not emit Windows event IDs. The evidence in
  `labs/05-acl-abuse-password-reset/evidence/` records the LDAP result code and
  the resulting identity instead; the Sigma rule above is the Windows
  equivalent that a production DC would raise.
- A slow, low-volume reset against one account may stay under SIEM correlation
  thresholds. Alerting on the *subject/target tier mismatch* is the durable
  control rather than on volume.
