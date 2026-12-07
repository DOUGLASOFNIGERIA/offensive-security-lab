# Detection - Silver ticket

## Why there is almost nothing to see on the DC

The KDC is never contacted. The service (here `smbd` on the DC) decrypts the
ticket with its own key, validates the PAC server signature with the same key,
and builds a token from the PAC's group list. No 4768 and no 4769 is generated
for the forged identity. On the DC, the only trace is the SMB session itself.

## Signals that do survive

| Signal | Where |
| --- | --- |
| SMB logon with `AuthenticationPackage = Kerberos` and a PAC whose groups do not match the account's real groups | 4624 / 4672 on the target |
| Service ticket lifetime far above policy | not logged; compare with cached-ticket files if EDR collects them |
| Kerberos logon to a service account that never logs on interactively | 4624 on the file server |
| PAC client name vs. the SMB session's claimed user | EDR / network inspection |
| Encryption type RC4 (`0x17`) for a service that normally uses AES | 4769 at the KDC, if a ticket was requested |

The strongest endpoint-side control is **privileged group verification**: if a
4624 shows `Administrator` logging on to SYSVOL from an unusual host, and the
source host has no 4768 for that user, the ticket was forged.

## Sigma rule

`detection/sigma/silver_ticket_anomaly.yml` focuses on the 4624/4672 pair:

```yaml
selection:
  event.code: "4624"
  winlog.event_data.LogonType: "3"
  winlog.event_data.AuthenticationPackageName: "Kerberos"
  winlog.event_data.TargetUserName: "Administrator"
filter_dc:
  winlog.event_data.WorkstationName|endswith: "$"
condition: selection and not filter_dc
```

Tune to your environment: service-to-service Kerberos logons are normal, so
baseline which accounts authenticate to which servers, then alert on new pairs.

## Detection gaps in this lab

The lab's DC is the file server, so the SMB session appears in the DC's own
Samba logs but not as a Windows 4624. The evidence for the lab is the structural
difference between the forged cache (one CIFS credential, no TGT) and the golden
ticket cache; the Sigma rule is the production equivalent for a Windows file
server.

## Why this is harder than golden tickets

Golden tickets can be caught by the 4769-without-4768 correlation because a TGT
exchange happens at use time. Silver tickets have no exchange. Defenders should
treat **service account key compromise as equivalent to the service's data** and
focus on preventing the hash theft (DCSync, Kerberoasting, LSA secrets)
rather than on detecting the ticket at use time.
