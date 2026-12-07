# Detection - Golden ticket

## Why it is quiet

The ticket is created on the attacker's machine. The DC sees only the
*service ticket* request (4769) that follows, and that request looks normal:
it is authenticated with a PAC signed by the real `krbtgt` key. There is no
4768 (TGT request) for the forged identity at the time of use, and no 4624 on
the DC unless the attacker logs on interactively.

That absence is the detection: **a 4769 for a user with no preceding 4768**.

## Indicators

| Indicator | Why it appears |
| --- | --- |
| TGT lifetime far above policy | `ticketer` defaults to 87600 hours |
| TGT issued outside a logon | no 4768/4624 correlation |
| Account name/SID mismatch in the PAC | forged PAC can claim any user |
| `krbtgt` service ticket from a workstation | normal only for DCs |
| Encryption type downgrade | `ticketer -nthash` produces RC4 (`0x17`) |
| Group membership that does not match AD | PAC is authoritative for the service |

The evidence for this lab shows the first two directly:
`02-forged-tgt.txt` records the lifetime, and there is no KDC interaction at
all until `03-getst.txt`.

## Sigma rule

`detection/sigma/golden_ticket_anomaly.yml` alerts on a 4769 where:

```yaml
selection:
  event.code: "4769"
  winlog.event_data.ServiceName: "krbtgt"
  winlog.event_data.TicketEncryptionType: "0x17"
filter_dc:
  winlog.event_data.IpAddress: "<DC IPs>"
condition: selection and not filter_dc
```

and, separately, on a 4768 whose ticket lifetime exceeds policy:

```yaml
selection:
  event.code: "4768"
  winlog.event_data.TicketOptions|contains: "0x40810010"
  # lifetime is not a native field; derive from 4768/4769 timestamps
```

Because Windows does not log ticket lifetime directly, the practical rule is
the **4769-without-4768** correlation, computed per user per host over a short
window.

## Additional signals

- **`krbtgt` password age.** A golden ticket survives until `krbtgt` is rotated
  twice. Alerting when the `krbtgt` password is older than 180 days is a
  hygiene control, not an attack detection.
- **SID history.** A forged PAC may carry extra SIDs; 4769 does not expose
  them, but 4624/4672 on the target can show unexpected privileged groups.
- **Service ticket for `krbtgt` from a non-DC host** - the lab's `getST` step
  requests a normal service ticket, but a request for a `krbtgt` service ticket
  from a workstation is always suspicious.

## Detection gaps in this lab

Samba does not emit 4768/4769. The evidence records the forged ticket's
structure and the KDC's acceptance; the Sigma rules are the Windows production
equivalent. Test them on a Windows DC before relying on them - Kerberos event
field names differ slightly between Windows versions.
