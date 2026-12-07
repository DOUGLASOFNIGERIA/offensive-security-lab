# Detection content

Sigma rules covering the techniques demonstrated in this repository. They are
written for **Windows Security event logs** (a production DC/CA), because the
lab DC is Samba and does not emit Windows event IDs. Each lab's `detection.md`
explains what is observable in the lab and what the Windows equivalent is.

| Rule | Event(s) | Technique | Lab |
| --- | --- | --- | --- |
| `anonymous_ldap_bind.yml` | 2889 | T1087.002 discovery | 01 |
| `asrep_roasting.yml` | 4768 `PreAuthType=0` | T1558.004 | 03 |
| `kerberoasting_rc4.yml` | 4769 RC4, non-machine SPN | T1558.003 | 04 |
| `password_reset_out_of_band.yml` | 4724 | T1098 ACL abuse | 05 |
| `dcsync_replication.yml` | 4662 replication GUIDs | T1003.006 | 06 |
| `golden_ticket_anomaly.yml` | 4769 `krbtgt` from non-DC | T1558.001 | 07 |
| `silver_ticket_anomaly.yml` | 4624 type 3 Kerberos | T1558.002 | 08 |
| `adcs_privileged_certificate.yml` | 4887 privileged SAN | T1642 ESC1/8 | 10 |
| `adcs_template_modified.yml` | 4899/4900 | T1642 ESC4 | 10 |

## Validating a rule

1. Install [sigma](https://github.com/SigmaHQ/sigma) and convert to your SIEM
   backend, e.g. `sigma convert -t sentinel -p windows <rule>`.
2. Replay the lab's event shape against a Windows test DC (labs 03-08 have the
   exact sequence in their READMEs and evidence).
3. Confirm the rule fires on the attack and **does not fire on the legitimate
   control** (a normal logon in lab 09 is the built-in negative test).

## Field-name caveat

Kerberos event fields differ between Windows versions and SIEM normalisation:

- `TicketEncryptionType` may be `0x17` or `23`.
- `ServiceName` may be `ServicePrincipalName`.
- `IpAddress` may be `IpAddress` or `ClientAddress`.

Validate the mapping with a known-good event from your own environment before
enabling alerting. A rule that never fires because of a field name is worse than
no rule, because it creates false assurance.

## Coverage gaps this content does not close

- Golden tickets are only reliably caught by the **4769-without-4768**
  correlation, which needs a stateful query (not a single Sigma rule). Implement
  it in the SIEM.
- Silver tickets leave no DC event at all; endpoint logon telemetry is required.
- ADCS rules require the CA to forward its security log. Verify log shipping
  first.

## Testing

`tests/test_offline.py` parses every rule, asserts the required Sigma keys, and
checks that the detection table above and the files on disk agree. Add a rule,
add a row; the test keeps the documentation honest.
