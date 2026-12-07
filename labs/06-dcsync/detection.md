# Detection - DCSync

## The event

On a Windows DC, a DCSync produces **4662** ("An operation was performed on an
object") with the *Control Access Rights* property set to one of:

| GUID | Right |
| --- | --- |
| `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes (Replicating Directory Changes) |
| `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes-All |
| `89e95b76-444d-4c62-991a-0facbeda640c` | DS-Replication-Get-Changes-In-Filtered-Set |

A single 4662 is normal on a DC: the KDC and other DCs replicate constantly.
The signal is a 4662 where:

- the subject is **not** a domain controller machine account (`*$`),
- the subject is **not** the DC's own replication account, and
- it is followed by an unusually broad replication (many objects) or by
  authentication from a workstation IP.

## Sigma rule

`detection/sigma/dcsync_replication.yml` encodes exactly that:

```yaml
selection:
  event.code: "4662"
  winlog.event_data.Properties|contains:
    - "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
    - "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
filter_dc:
  winlog.event_data.SubjectUserName|endswith: "$"
  winlog.event_data.SubjectDomainName: "NT AUTHORITY"
condition: selection and not filter_dc
```

Tune `filter_dc` so that only the accounts your DCs actually use for
replication are excluded - a blanket `*$` filter is bypassed by a machine
account the attacker controls.

## Network-level signal

DRSUAPI replication runs over the `drsuapi` named pipe on TCP 445. A workstation
that suddenly opens an SMB connection to a DC and negotiates the `drsuapi`
pipe is worth alerting on, especially outside change windows:

```text
TCP 445 -> DC, SMB2 tree connect to \\dc01\IPC$, named pipe drsuapi
```

Sysmon Event ID 17/18 (pipe created/connected) or Zeek `smb_pipe` logs can
surface this. This lab's DC answers on `127.0.0.1:445`, so the network signal
is deliberately absent; the evidence is the successful replication itself.

## Additional high-value detections

- **Honeytoken account replication.** Place a decoy account whose hash is never
  used; any replication that includes it is malicious by definition.
- **`krbtgt` password change** (Event 4724 on the krbtgt account) - a
  defensive action, but also an attacker trying to lock out the real admins.
- **4662 volume baseline.** Measure normal replication volume per DC per hour;
  a full-domain DCSync from one non-DC principal stands far above it.

## Detection gaps

- If the attacker uses a compromised Domain Admin, the subject is a legitimate
  privileged account - tiering and PAM are the only durable controls.
- Samba (this lab) does not emit Windows 4662 events. The lab records the
  successful replication and the resulting hashes; the Sigma rule is the
  Windows production equivalent.
