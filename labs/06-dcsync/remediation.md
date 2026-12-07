# Remediation - DCSync

## Immediate containment after a suspected DCSync

1. **Rotate `krbtgt` twice.** Two rotations, separated by more than the maximum
   TGT lifetime (10 hours by default), invalidate every forged and stolen
   ticket. One rotation leaves tickets signed by the previous key valid.
2. **Rotate every privileged account** (Domain Admins, Enterprise Admins,
   Administrators, service accounts with delegation) and the DC machine
   account passwords (`Reset-ComputerMachinePassword`).
3. **Reset `Administrator`** and any account whose hash was in the replication
   scope. Assume all of them are compromised.
4. **Hunt for persistence**: Golden Tickets (lab 07), Silver Tickets (lab 08),
   `AdminSDHolder` modifications, new `DS-Replication` ACEs, and new machine
   accounts with replication rights.

## Reduce the blast radius

- **Tiered administration.** Domain Admins should not log on to workstations or
  member servers. Use Privileged Access Workstations, and separate
  Tier-0/Tier-1/Tier-2 accounts. The lab's chain starts because a Tier-1
  principal could touch a Tier-0 object.
- **Just-enough administration.** Remove standing Domain Admin membership;
  use time-bound group membership (PIM/JIT).
- **Protected Users** for Tier-0 accounts: no NTLM, no delegation, no
  credential caching.
- **Credential Guard / LSA protection** on admin workstations to slow down
  credential theft that leads to a Domain Admin in the first place.
- **Disable NTLM** where possible. DCSync itself uses Kerberos or NTLM for the
  initial authentication; removing NTLM removes a large downgrade surface.

## Audit replication rights

Enumerate who holds the replication extended rights on the domain head:

```powershell
# Windows
(Get-Acl "AD:DC=lab,DC=local").Access |
  Where-Object { $_.ObjectType -in @(
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") } |
  Select-Object IdentityReference, ActiveDirectoryRights
```

```bash
# Samba lab
samba-tool dsacl get --objectdn="DC=lab,DC=local" | grep -iE "1131f6aa|1131f6ad"
```

Only Domain Controllers and a tightly-scoped backup/management account should
appear. Any other trustee is a finding.

## Detection coverage

Deploy `detection/sigma/dcsync_replication.yml` and pair it with a honeytoken
account. Test the rule by running this lab's solver against a Windows DC in a
test domain and confirming the alert fires with the expected subject.
