# Remediation - Ticket forensics

## Build the detection, then fix the source

Ticket forgery is a *symptom*. The fix is to stop the key material from
leaving the directory:

| Lab | Root cause | Fix |
| --- | --- | --- |
| 05 | Excessive ACL on a Tier-0 object | remove the ACE, tier the helpdesk role (lab 05 remediation) |
| 06 | Domain Admin can replicate | tiering, JIT admin, audit replication rights |
| 07 | `krbtgt` hash extracted | double `krbtgt` rotation, tier-0 isolation |
| 08 | machine/service key extracted | gMSA, service isolation, rotate the service key |
| 09 | no detection | deploy the Sigma rules, baseline, honeytoken |

## Operational checklist

- [ ] Kerberos audit policy enabled on all DCs (*Audit Kerberos Service Ticket
      Operations* and *Audit Kerberos Authentication Service*).
- [ ] 4769-without-4768 correlation deployed with a 10-minute window.
- [ ] `krbtgt` password age monitored; rotation runbook tested.
- [ ] Honeytoken user that never authenticates; alert on any 4768/4769 for it.
- [ ] Service accounts inventoried; gMSA where supported.
- [ ] Domain Admins do not log on to workstations; PAWs in use.
- [ ] Ticket caches (`*.ccache`, `*.kirbi`) blocked from being written to
      shared drives by EDR policy.
- [ ] Quarterly purple-team exercise: run labs 07-09 against a test DC and
      confirm alerts fire.

## Retention

Kerberos events are the evidence base for post-incident forensics. Retain
4768/4769/4771/4776 and 4624 type 3 for at least 90 days hot and 1 year cold.
An incident discovered weeks after a golden ticket was minted is only
reconstructable if those events still exist.

## Verify

- Re-run lab 09 after deploying the rules in a Windows test domain: the
  structural verdict should match, and the SIEM should raise golden/silver
  alerts for the forged caches.
- Confirm a legitimate `getTGT` + SMB session produces **no** golden/silver
  alert (false-positive check). This is the most important validation step.
