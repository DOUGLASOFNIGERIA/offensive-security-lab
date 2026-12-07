# Detection - ADCS abuse

> Reference lab: the events below are produced by a Windows CA, not by the
> Samba DC in this repository.

## Certificate Services events

| Event | Meaning | Use |
| --- | --- | --- |
| 4886 | A certificate request was received | baseline requester/template pairs |
| 4887 | A request was approved and a certificate issued | alert on privileged SANs |
| 4888 | A certificate request was denied | failed ESC attempts |
| 4899 | A certificate template was updated | ESC4 |
| 4900 | Template security was updated | ESC4 |
| 4898 | A template was loaded | inventory |

The high-fidelity pair is **4886/4887 for a client-auth template by a requester
who does not normally enrol**. The `Request Attributes`/`SAN` fields in 4887
show the requested subject; a SAN for `administrator@domain` from
`hd.support` is unambiguous.

## PKINIT logon

A certificate logon produces a 4768 with a certificate pre-auth type, and often
a 4624 type 3 on the target. Correlate:

- 4887 issued to requester A,
- 4768 PKINIT for account B shortly afterwards, where B != A,
- 4624/4672 for B from A's host.

That sequence is the ESC1 impact path.

## ESC8 relay signal

NTLM relay to Web Enrollment looks like:

```text
POST /certsrv/certfnsh.asp
Authorization: NTLM <base64>
Content-Type: application/x-www-form-urlencoded
```

from a host that is not the DC, carrying a machine account's NTLM
authentication. Correlate IIS logs with 4624 type 3 on the CA for a DC machine
account from an unexpected source. Disabling NTLM on the CA and requiring
Extended Protection for Authentication removes the primitive.

## Sigma rules

- `detection/sigma/adcs_privileged_certificate.yml` - 4887 with a privileged
  SAN or a sensitive template.
- `detection/sigma/adcs_template_modified.yml` - 4899/4900 outside a change
  window.

## Detection gaps

- Certipy's output is not visible to the CA; only the resulting enrollment is.
- A certificate logon via PKINIT is a legitimate authentication method, so the
  event itself is not malicious - the *mapping* between requester and subject
  is the signal.
- If the CA is not forwarding events to the SIEM, none of this works. Verify
  the CA's audit policy and log shipping before relying on these rules.
